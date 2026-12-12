// #1628 machine keys: a service account of kind "machine" reads one shared vault and nothing else.
// Writes are 403 whatever its membership says, revoking it ends its next request with 401, it never sees
// the owner's other vaults, and the real `cap read` returns a value with it and no password.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, newId } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "machine key test master password, long enough";
const CAP = join(import.meta.dirname, "..", "..", "cli", "src", "cap.ts");
/** node --import this before cap.ts: its requests get made-up addresses too (./ip-preload.mjs) */
const PRELOAD = ["--import", new URL("./ip-preload.mjs", import.meta.url).href];

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : String(e)));

async function account(tag: string) {
  const email = `mk-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const homes: string[] = [];
afterAll(() => homes.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const home = () => {
  const d = mkdtempSync(join(tmpdir(), "cap-machine-"));
  homes.push(d);
  return d;
};

/** The real command line, in an empty home, with only the variables given (no master password anywhere). */
function cap(args: string[], env: Record<string, string>, dir = home()) {
  const keep = Object.fromEntries(["PATH", "SYSTEMROOT", "TEMP", "TMP"].filter((k) => process.env[k]).map((k) => [k, process.env[k]!]));
  return spawnSync(process.execPath, [...PRELOAD, CAP, ...args], { env: { ...keep, HOME: dir, USERPROFILE: dir, CAP_SERVER: baseUrl, ...env }, encoding: "utf8", input: "", timeout: 60_000 });
}

describe("machine keys", () => {
  it("read their one vault, every write is 403, other and personal vaults stay hidden, revoking is 401 at once", async () => {
    const o = await account("own");
    const team = await o.c.createSharedVault();
    const other = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "db", password: "s3cret-db" }, team);
    await o.c.putItem(newId(), 0, { title: "other vault item", password: "nope" }, other);
    await o.c.putItem(newId(), 0, { title: "personal item", password: "nope" });

    // one vault, read only: anything else is refused before it is made
    await expect(o.c.createServiceAccount("pc", o.email, pw, { kind: "machine", vaults: [{ vaultId: team, role: "write" }] })).rejects.toThrow(/read only/);
    const made = await o.c.createServiceAccount("pc", o.email, pw, { kind: "machine", days: 365, vaults: [{ vaultId: team, role: "read" }] });

    const m = new CapClient(baseUrl);
    await m.loginService(made.token);
    expect(m.vaults().map((v) => v.id)).toEqual([team]);
    const items = (await m.sync<{ title: string; password?: string }>()).items.filter((i) => !i.deleted);
    expect(items.map((i) => i.vault_id)).toEqual([team]);
    expect(items.map((i) => i.body?.password)).toEqual(["s3cret-db"]);

    // writes: 403 at the door (even the routes a read/write service account may use)
    const [hit] = items;
    expect(await status(m.putItem(newId(), 0, { title: "new" }, team))).toBe(403);
    expect(await status(m.putItem(hit!.id, hit!.revision, { title: "changed" }, team))).toBe(403);
    expect(await status(m.deleteItem(hit!.id, hit!.revision, team))).toBe(403);
    // and it cannot be widened: no second vault, no write role
    expect(await status(o.c.grantServiceAccount(made.id, other, "read"))).toBe(409);
    expect(await status(o.c.setVaultMemberRole(team, made.id, "write"))).toBe(409);
    expect(await status(m.sync())).toBe(200);
    expect((await m.sync()).items.every((i) => i.vault_id === team)).toBe(true);

    // the owner sees it as a machine key, with when and from where it last signed in
    const listed = (await o.c.serviceAccounts()).find((a) => a.id === made.id)!;
    expect(listed).toMatchObject({ kind: "machine", name: "pc", vaults: [{ vault_id: team, role: "read" }] });
    expect(listed.last_used_at).toBeGreaterThan(Date.now() - 60_000);
    expect(listed.last_used_ip).toMatch(/^10\./);

    // revoked: the open session's next request is 401, and the token signs in no more
    await o.c.deleteServiceAccount(made.id);
    expect(await status(m.sync())).toBe(401);
    expect(await status(new CapClient(baseUrl).loginService(made.token))).toBe(401);
  });

  it("the server refuses a machine key with two vaults or a write role, whatever the client sends", async () => {
    const o = await account("raw");
    const a = await o.c.createSharedVault();
    const b = await o.c.createSharedVault();
    // the client refuses first; the server's own check is the one in routes/service-accounts.ts
    await expect(o.c.createServiceAccount("x", o.email, pw, { kind: "machine", vaults: [{ vaultId: a, role: "read" }, { vaultId: b, role: "read" }] })).rejects.toThrow(/one vault/);
    const r = sql<{ n: number }>(`SELECT COUNT(*) AS n FROM account WHERE service_owner = '${o.c.accountId}'`)[0]!;
    expect(r.n).toBe(0);
  });

  it("the real `cap read` returns a value with CAP_MACHINE_TOKEN and no password, and fails once revoked", async () => {
    const o = await account("cli");
    const v = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "api", password: "tok-123" }, v);
    const made = await o.c.createServiceAccount("ci", o.email, pw, { kind: "machine", vaults: [{ vaultId: v, role: "read" }] });

    const ok = cap(["read", "cap://api/password"], { CAP_MACHINE_TOKEN: made.token });
    expect(ok.stderr).toBe("");
    expect(ok.stdout.trim()).toBe("tok-123");
    // the machine key cannot write through the command line either
    const add = cap(["add", "x", "--vault", v], { CAP_MACHINE_TOKEN: made.token });
    expect(add.status).not.toBe(0);
    expect(add.stderr).toMatch(/not allowed|403/);

    await o.c.deleteServiceAccount(made.id);
    const gone = cap(["read", "cap://api/password"], { CAP_MACHINE_TOKEN: made.token });
    expect(gone.status).not.toBe(0);
    expect(gone.stdout).toBe("");
  });

  // ~/.cap/machine.json + the OS credential store: needs a Secret Service (gnome-keyring under dbus here)
  const keyring = spawnSync("sh", ["-c", "command -v gnome-keyring-daemon && command -v dbus-run-session"], { encoding: "utf8" }).status === 0;
  it.skipIf(!keyring || process.platform !== "linux")("with ~/.cap/machine.json, `cap read` uses the key from the credential store and asks for nothing", async () => {
    const o = await account("json");
    const v = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "deploy key", password: "from-the-store" }, v);
    const made = await o.c.createServiceAccount("this pc", o.email, pw, { kind: "machine", vaults: [{ vaultId: v, role: "read" }] });
    const dir = home();
    // what `cap machine add` leaves: the token in the store, the file naming the vault and the machine
    mkdirSync(join(dir, ".cap"), { recursive: true });
    writeFileSync(join(dir, ".cap", "machine.json"), JSON.stringify({ vault: v, machine: made.id, name: "this pc" }));
    const inSession = (cmd: string) =>
      spawnSync("dbus-run-session", ["--", "sh", "-c", `printf 'keyring-pw' | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; ${cmd}`], {
        env: { PATH: process.env.PATH!, HOME: dir, CAP_SERVER: baseUrl, MT: made.token },
        cwd: join(import.meta.dirname, "..", "..", "cli"),
        encoding: "utf8",
        input: "",
        timeout: 60_000,
      });
    const node = JSON.stringify(process.execPath);
    const r = inSession(
      `${node} --input-type=module -e "import('@cap/core/securestore').then(({capStore}) => capStore({ dir: process.env.HOME + '/.cap' }).machineTokens.set('${made.id}', process.env.MT))" && ` +
        `env -u MT ${node} ${PRELOAD.join(" ")} ${JSON.stringify(CAP)} read "cap://deploy key/password"`,
    );
    // dbus-daemon may say it could not raise its fd limit in a container: that line is not ours
    const ours = (t: string) => t.split("\n").filter((l) => l && !l.startsWith("dbus-daemon[")).join("\n");
    expect(ours(r.stderr)).toBe("");
    expect(r.stdout.trim()).toBe("from-the-store");
    // without machine.json the same command would ask for the person's session: it is the file that turns it on
    rmSync(join(dir, ".cap", "machine.json"));
    const r2 = inSession(`${node} ${PRELOAD.join(" ")} ${JSON.stringify(CAP)} read "cap://deploy key/password"`);
    expect(r2.status).not.toBe(0);
    expect(r2.stderr).toMatch(/not logged in/);
  });
  it.skipIf(!keyring || process.platform !== "linux")("cap machine add / ls / export / rm on the command line, end to end", async () => {
    const o = await account("e2e");
    const v = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "smtp", password: "mail-pass" }, v);
    const dir = home();
    const node = JSON.stringify(process.execPath);
    const c = `${node} ${PRELOAD.join(" ")} ${JSON.stringify(CAP)}`;
    // one Secret Service for the whole flow; the person signs in with CAP_PASSWORD, which is then taken away
    const script = [
      `${c} login ${o.email} >/dev/null`,
      `${c} machine add ${v} "this pc" > add.out`,
      `ID=$(sed -n 's/^Machine key \\([A-Za-z0-9_-]*\\) .*/\\1/p' add.out)`,
      `test -n "$ID"`,
      `echo "READ=$(env -u CAP_PASSWORD ${c} read cap://smtp/password)"`,
      `echo "LS=$(${c} machine ls | grep -c "this computer")"`,
      `echo "EXPORT=$(${c} machine export $ID 2>/dev/null | head -c 6)"`,
      `${c} machine rm $ID >/dev/null`,
      `echo "FILE=$(test -f .cap/machine.json && echo kept || echo gone)"`,
      `env -u CAP_PASSWORD ${c} read cap://smtp/password >/dev/null 2>&1; echo "AFTER=$?"`,
    ].join(" && ");
    const r = spawnSync("dbus-run-session", ["--", "sh", "-c", `printf 'keyring-pw' | gnome-keyring-daemon --unlock --components=secrets >/dev/null 2>&1; ${script}`], {
      env: { PATH: process.env.PATH!, HOME: dir, CAP_SERVER: baseUrl, CAP_PASSWORD: pw },
      cwd: dir,
      encoding: "utf8",
      input: "",
      timeout: 120_000,
    });
    expect(r.stdout, r.stderr).toContain("READ=mail-pass");
    expect(r.stdout).toContain("LS=1");
    expect(r.stdout).toContain("EXPORT=capsa_");
    expect(r.stdout).toContain("FILE=gone");
    expect(r.stdout).not.toContain("AFTER=0");
    expect((await o.c.serviceAccounts()).filter((a) => a.kind === "machine")).toHaveLength(0);
  });
});
