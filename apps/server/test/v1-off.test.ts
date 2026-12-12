// #1765 (audit T-60, docs/PQ_SHARING.md §3.5 phase 3): v1 off. Once a shared vault has two or more people
// and every one of them holds an X-Wing seal of its key, no device writes a v1 (X25519) seal for a person in
// it again, and the server marks it (vault.v1_off) and refuses such seals. #1818: service accounts too (they
// have an X-Wing key since then). A vault with only its owner stays open to members on older apps.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, newId, OldKeyMembers, sealVaultKey, fromB64url, newServiceAccount, toB64url, wrap } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "v1 off test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function account(tag: string) {
  const email = `v1off-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const seals = (vault: string) =>
  sql<{ a: string; w: string }>(`SELECT account_id AS a, wrapped_vault_key AS w FROM vault_member WHERE vault_id = '${vault}'`);
const v1Off = (vault: string) => sql<{ f: number }>(`SELECT v1_off AS f FROM vault WHERE id = '${vault}'`)[0]!.f;
const gen = (vault: string) => sql<{ g: number }>(`SELECT key_gen AS g FROM vault WHERE id = '${vault}'`)[0]!.g;
const call = <T>(c: CapClient, method: string, path: string, body?: unknown) =>
  (c as unknown as { call<R>(m: string, p: string, b?: unknown): Promise<R> }).call<T>(method, path, body);

/** A service account as an app from before #1818 makes it: X25519 only, a v1 seal, the v1 key_seal. */
async function oldServiceAccount(o: { c: CapClient; email: string }, vault: string): Promise<string> {
  const c = o.c as unknown as {
    need(): { vk: Uint8Array };
    sharedVault(id: string): { key: Uint8Array; keyGen?: number };
    authKeyOf(e: string, p: string): Promise<Uint8Array>;
  };
  const sa = await newServiceAccount(baseUrl);
  const v = c.sharedVault(vault);
  await call(o.c, "POST", "/api/service-accounts", {
    account_id: sa.accountId,
    name: "old ci",
    public_key: toB64url(sa.keys.publicKey),
    key_seal: await wrap(c.need().vk, sa.keys.publicKey, `cap/v1/sa-pub|${sa.accountId}`),
    ak: toB64url(sa.keys.ak),
    owner_ak: toB64url(await c.authKeyOf(o.email, pw)),
    grants: [{ vault_id: vault, role: "read", key_gen: v.keyGen ?? 0, wrapped_vault_key: await sealVaultKey(sa.keys.publicKey, v.key, vault, sa.accountId) }],
  });
  return sa.accountId;
}

describe("phase 3: v1 seals stop in all-v2 vaults", () => {
  it("a vault with only its owner still takes a member on an older app", async () => {
    const a = await account("solo");
    const b = await account("old");
    const vault = await a.c.createSharedVault();
    expect(seals(vault)[0]!.w.startsWith("x2.")).toBe(true);
    expect(v1Off(vault)).toBe(0);
    expect(await a.c.vaultV1Off(vault)).toBe(false);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    expect(seals(vault).find((s) => s.a === b.c.accountId)!.w.startsWith("x2.")).toBe(false);
    expect(v1Off(vault)).toBe(0);
  });

  it("owner and member on v2: the vault turns v1-off; an old code is refused on the device and on the server", async () => {
    const a = await account("own");
    const b = await account("new");
    const c = await account("old2");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    expect(seals(vault).every((s) => s.w.startsWith("x2."))).toBe(true);
    expect(v1Off(vault)).toBe(1);
    await a.c.reloadVaults();
    expect(await a.c.vaultV1Off(vault)).toBe(true);

    // the device refuses before anything is sealed or sent
    await expect(a.c.addVaultMember(vault, await c.c.myContactCode(1), "write")).rejects.toBeInstanceOf(OldKeyMembers);
    expect(seals(vault).length).toBe(2);

    // the server refuses a v1 seal for a person even when a device sends one
    const cKey = (await c.c.myContactCode(1)).split(".")[1]!;
    const v1seal = await sealVaultKey(fromB64url(cKey), new Uint8Array(32), vault, c.c.accountId!);
    await expect(
      call(a.c, "POST", `/api/vaults/${vault}/members`, { account_id: c.c.accountId, public_key: cKey, role: "write", key_gen: gen(vault), wrapped_vault_key: v1seal }),
    ).rejects.toMatchObject({ status: 409 });
    expect(seals(vault).length).toBe(2);

    // a v2 code still works
    await a.c.addVaultMember(vault, await c.c.myContactCode(), "read");
    expect(seals(vault).every((s) => s.w.startsWith("x2."))).toBe(true);
  });

  it("the phase-2 rotation turns the vault v1-off, and a rotation with a v1 seal for a person is refused after that", async () => {
    const a = await account("own2");
    const b = await account("mem2");
    const vault = await a.c.createSharedVault();
    const id = newId();
    await a.c.putItem(id, 0, { title: "kept" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    expect(v1Off(vault)).toBe(0);
    await b.c.reloadVaults();
    await b.c.upgradeMyRosterKeys();
    expect(await a.c.upgradeVault(vault)).toBe(true);
    expect(seals(vault).every((s) => s.w.startsWith("x2."))).toBe(true);
    expect(v1Off(vault)).toBe(1);
    const g = gen(vault);

    // straight to the server: the same rotation but with a v1 seal for b
    const bKey = (await b.c.myContactCode(1)).split(".")[1]!;
    const aKey = (await a.c.myContactCode(1)).split(".")[1]!;
    const items = sql<{ id: string; r: number; w: string }>(`SELECT id, revision AS r, wrapped_ik AS w FROM item WHERE vault_id = '${vault}' AND deleted_at IS NULL`);
    const k = new Uint8Array(32);
    await expect(
      call(a.c, "POST", `/api/vaults/${vault}/rotate`, {
        key_gen: g,
        members: { [a.c.accountId!]: await sealVaultKey(fromB64url(aKey), k, vault, a.c.accountId!), [b.c.accountId!]: await sealVaultKey(fromB64url(bKey), k, vault, b.c.accountId!) },
        items: items.map((i) => ({ id: i.id, revision: i.r, wrapped_ik: i.w })),
      }),
    ).rejects.toMatchObject({ status: 409 });
    expect(gen(vault)).toBe(g);

    // b still reads it
    const fresh = new CapClient(baseUrl);
    await fresh.login(b.email, pw);
    expect((await fresh.sync()).items.find((i) => i.id === id)!.body).toMatchObject({ title: "kept" });
  });

  it("the device does not need the server's flag: a cleared v1_off does not bring v1 seals back", async () => {
    const a = await account("own3");
    const b = await account("mem3");
    const c = await account("old3");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    sql(`UPDATE vault SET v1_off = 0 WHERE id = '${vault}'`);
    await a.c.reloadVaults();
    // the roster (under the vault key) says everyone holds a v2 seal
    await expect(a.c.addVaultMember(vault, await c.c.myContactCode(1), "write")).rejects.toBeInstanceOf(OldKeyMembers);
    expect(seals(vault).length).toBe(2);
  });

  it("a removal in a v1-off vault that would leave a person on v1 is refused before anything is sent", async () => {
    const a = await account("own4");
    const b = await account("old4");
    const c = await account("mem4");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(), "write");
    // the flag the server keeps (e.g. set by an older migration path) is enough for the device to stop
    sql(`UPDATE vault SET v1_off = 1 WHERE id = '${vault}'`);
    await a.c.reloadVaults();
    const g = gen(vault);
    await expect(a.c.removeVaultMember(vault, c.c.accountId!)).rejects.toBeInstanceOf(OldKeyMembers);
    expect(gen(vault)).toBe(g);
    expect(seals(vault).length).toBe(3);
  });

  it("#1818: a service account is sealed with v2 and, in a v1-off vault, refused a v1 seal (on the device and on the server)", async () => {
    const a = await account("own5");
    const b = await account("mem5");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    expect(v1Off(vault)).toBe(1);
    const made = await a.c.createServiceAccount("ci", a.email, pw, { vaults: [{ vaultId: vault, role: "read" }] });
    expect(seals(vault).find((s) => s.a === made.id)!.w.startsWith("x2.")).toBe(true);
    expect(v1Off(vault)).toBe(1);

    // a rotation (b leaves) seals the service account with v2 again, from the roster pin
    await a.c.reloadVaults();
    await a.c.removeVaultMember(vault, b.c.accountId!);
    expect(seals(vault).find((s) => s.a === made.id)!.w.startsWith("x2.")).toBe(true);

    // straight to the server: the same rotation but with a v1 seal for the service account
    const g = gen(vault);
    const saPub = sql<{ p: string }>(`SELECT public_key AS p FROM account WHERE id = '${made.id}'`)[0]!.p;
    const items = sql<{ id: string; r: number; w: string }>(`SELECT id, revision AS r, wrapped_ik AS w FROM item WHERE vault_id = '${vault}' AND deleted_at IS NULL`);
    const own = seals(vault).find((s) => s.a === a.c.accountId)!.w;
    await expect(
      call(a.c, "POST", `/api/vaults/${vault}/rotate`, {
        key_gen: g,
        members: { [a.c.accountId!]: own, [made.id]: await sealVaultKey(fromB64url(saPub), new Uint8Array(32), vault, made.id) },
        items: items.map((i) => ({ id: i.id, revision: i.r, wrapped_ik: i.w })),
      }),
    ).rejects.toMatchObject({ status: 409 });
    expect(gen(vault)).toBe(g);
  });

  it("#1818: a service account made before (v1 only) is refused in a v1-off vault, and keeps a vault with it open to v1", async () => {
    const a = await account("own6");
    const b = await account("mem6");
    // the old app: no public_key_v2, a v1 seal
    const kept = await a.c.createSharedVault();
    const old = await oldServiceAccount(a, kept);
    expect(seals(kept).find((s) => s.a === old)!.w.startsWith("x2.")).toBe(false);
    await a.c.addVaultMember(kept, await b.c.myContactCode(), "write");
    // two people on v2, but the old service account holds a v1 seal: not v1-off
    expect(v1Off(kept)).toBe(0);
    await a.c.reloadVaults();
    expect(await a.c.vaultV1Off(kept)).toBe(false);

    const off = await a.c.createSharedVault();
    await a.c.addVaultMember(off, await b.c.myContactCode(), "write");
    expect(v1Off(off)).toBe(1);
    await a.c.reloadVaults();
    await expect(a.c.grantServiceAccount(old, off, "read")).rejects.toBeInstanceOf(OldKeyMembers);
    // straight to the server with a v1 seal
    const saPub = sql<{ p: string }>(`SELECT public_key AS p FROM account WHERE id = '${old}'`)[0]!.p;
    await expect(
      call(a.c, "POST", `/api/vaults/${off}/members`, {
        account_id: old,
        public_key: saPub,
        role: "read",
        key_gen: gen(off),
        wrapped_vault_key: await sealVaultKey(fromB64url(saPub), new Uint8Array(32), off, old),
      }),
    ).rejects.toMatchObject({ status: 409 });
    expect(seals(off).some((s) => s.a === old)).toBe(false);
  });
});
