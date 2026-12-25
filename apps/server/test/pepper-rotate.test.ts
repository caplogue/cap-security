// 監査 T-15: replacing PEPPER and moving the TOTP seals to their own key, against the real Worker.
// One D1, the server restarted with different secrets (as an operator would, docs/THREAT_MODEL.md "Replacing PEPPER"):
//   1. PEPPER only (as today): accounts are made, one turns on an authenticator app
//   2. PEPPER + PEPPER_NEXT + TOTP_SEAL_KEY: the old accounts still sign in, and the sign-in moves auth_hash
//      to version 2; the old TOTP seal still opens and moves to TOTP_SEAL_KEY; the recovery code (version 1)
//      still works; an unknown email gets the same answer as before
//   3. PEPPER_NEXT + TOTP_SEAL_KEY only: the moved account signs in (with its app), one that never moved does not
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, type SecondFactorHandler } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const serverDir = inject("serverDir");
const wrangler = inject("wrangler");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const config = join(serverDir, "wrangler.test.local.jsonc");
const persist = mkdtempSync(join(tmpdir(), "cap-pepper-"));
const pw = "pepper rotation test master password, long enough";
const PEPPER = randomBytes(32).toString("hex");
const PEPPER_NEXT = randomBytes(32).toString("hex");
const TOTP_SEAL_KEY = randomBytes(32).toString("hex");

let child: ChildProcess | undefined;
afterAll(() => {
  child?.kill("SIGTERM");
  try {
    rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  } catch {}
});

const freePort = () =>
  new Promise<number>((resolve) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => resolve(p));
    });
  });

async function stop() {
  if (!child) return;
  const c = child;
  child = undefined;
  const gone = new Promise((r) => c.once("exit", r));
  c.kill("SIGTERM");
  await gone;
}

/** wrangler dev on the shared D1 with these secrets; resolves to its URL. */
async function serve(vars: Record<string, string>): Promise<string> {
  await stop();
  const port = await freePort();
  const args = [wrangler, "dev", "-c", config, "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    "--inspector-port", String(await freePort()), "--show-interactive-dev-session=false",
    ...Object.entries({ SIGNUP: "open", ...vars }).flatMap(([k, v]) => ["--var", `${k}:${v}`])];
  child = spawn(process.execPath, args, { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stdout!.on("data", (d) => (log += d));
  child.stderr!.on("data", (d) => (log += d));
  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 120_000;
  for (;;) {
    try {
      if ((await fetch(`${url}/api/health`)).ok) return url;
    } catch {}
    if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

function sql<T>(query: string): T[] {
  const out = execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "-c", config, "--local", "--persist-to", persist, "--json", "--command", query], {
    cwd: serverDir, env, encoding: "utf8",
  });
  return JSON.parse(out)[0].results as T[];
}
const row = (email: string) =>
  sql<{ pepper_ver: number; recovery_pepper_ver: number; auth_hash: string; totp_enc: string | null }>(
    `SELECT pepper_ver, recovery_pepper_ver, auth_hash, totp_enc FROM account WHERE email = '${email}'`,
  )[0]!;

function b32dec(s: string): Buffer {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const out: number[] = [];
  let bits = 0, val = 0;
  for (const ch of s) {
    val = (val << 5) | abc.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function code(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const nowStep = () => Math.floor(Date.now() / 1000 / 30);
const byTotp = (secret: string, step: number): SecondFactorHandler => (s) => s.finishCode("totp", code(secret, step));

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}
const prelogin = (url: string, email: string) =>
  fetch(`${url}/api/prelogin`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }) }).then((r) => r.json());

describe("replacing PEPPER (監査 T-15)", () => {
  const tag = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const mover = `pepper-mover-${tag}@example.test`; // signs in during the replacement, has an authenticator app
  const stayer = `pepper-stayer-${tag}@example.test`; // never signs in during it
  const recoverer = `pepper-recover-${tag}@example.test`; // uses the recovery code during it
  const unknown = `pepper-nobody-${tag}@example.test`;
  let secret = "";
  let recoveryCode = "";
  let step = 0;
  let fakeBefore: unknown;
  /** The next unused 30-second step the server accepts (the current one or the one before, each once; ASVS V6.5.5): waits for it. */
  async function nextStep() {
    while (nowStep() < step + 1) await new Promise((r) => setTimeout(r, 1000));
    step = nowStep();
    return step;
  }

  it("1. PEPPER only: accounts and an authenticator app made the old way (version 1)", async () => {
    execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "-c", config, "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
    const url = await serve({ PEPPER });
    const a = new CapClient(url);
    await a.register(mover, pw);
    await a.login(mover, pw);
    secret = (await a.setupTotp(mover, pw)).secret;
    step = nowStep();
    await a.enableTotp(code(secret, step));
    await new CapClient(url).register(stayer, pw);
    recoveryCode = (await new CapClient(url).register(recoverer, pw)).recoveryCode;
    expect(row(mover).pepper_ver).toBe(1);
    expect(row(mover).totp_enc).toMatch(/^v1-1\./);
    fakeBefore = await prelogin(url, unknown);
  });

  it("2. PEPPER + PEPPER_NEXT + TOTP_SEAL_KEY: old accounts sign in and move to version 2; old seals open and move", async () => {
    const url = await serve({ PEPPER, PEPPER_NEXT, TOTP_SEAL_KEY });
    const before = row(mover).auth_hash;
    const b = new CapClient(url);
    // the old seal (made with PEPPER) still opens: the app's code signs in
    await b.login(mover, pw, { secondFactor: byTotp(secret, await nextStep()) });
    expect(b.token).toBeTruthy();
    const r = row(mover);
    expect(r.pepper_ver).toBe(2);
    expect(r.auth_hash).not.toBe(before);
    expect(r.recovery_pepper_ver).toBe(1); // the sign-in has the AK, not the recovery key
    expect(r.totp_enc).toMatch(/^v2\./);
    // the moved hash is right: signing in again works (and changes nothing)
    const again = new CapClient(url);
    await again.login(mover, pw, { secondFactor: byTotp(secret, await nextStep()) });
    expect(row(mover).auth_hash).toBe(r.auth_hash);
    // a wrong password is still refused
    expect(await status(new CapClient(url).login(stayer, "wrong password, but long enough"))).toBe(401);
    expect(row(stayer).pepper_ver).toBe(1);
    // the recovery code made with version 1 still works; the reset writes both hashes with version 2
    const rec = new CapClient(url);
    await rec.recover(recoverer, recoveryCode, pw);
    const rr = row(recoverer);
    expect([rr.pepper_ver, rr.recovery_pepper_ver]).toEqual([2, 2]);
    // new accounts start at version 2
    const fresh = `pepper-fresh-${tag}@example.test`;
    await new CapClient(url).register(fresh, pw);
    expect([row(fresh).pepper_ver, row(fresh).recovery_pepper_ver]).toEqual([2, 2]);
    // an unknown email gets the same made-up answer as before (it must not tell it apart from a real one)
    expect(await prelogin(url, unknown)).toEqual(fakeBefore);
  });

  it("3. PEPPER_NEXT + TOTP_SEAL_KEY only: the moved account signs in with its app; one never moved does not", async () => {
    const url = await serve({ PEPPER_NEXT, TOTP_SEAL_KEY });
    const c = new CapClient(url);
    await c.login(mover, pw, { secondFactor: byTotp(secret, await nextStep()) });
    expect(c.token).toBeTruthy();
    await new CapClient(url).login(recoverer, pw);
    // the account that never signed in during the replacement still has a version-1 hash: the steps in
    // docs/THREAT_MODEL.md say to wait for it (or reset it) before PEPPER is removed
    expect(await status(new CapClient(url).login(stayer, pw))).toBe(401);
  });

  it("PEPPER alone (here as version 2, after a finished replacement): new hashes and seals use that version", async () => {
    const url = await serve({ PEPPER: PEPPER_NEXT, PEPPER_VER: "2" });
    const e = `pepper-plain-${tag}@example.test`;
    const a = new CapClient(url);
    await a.register(e, pw);
    await a.login(e, pw);
    const s = (await a.setupTotp(e, pw)).secret;
    const st = nowStep();
    await a.enableTotp(code(s, st));
    expect(row(e).pepper_ver).toBe(2);
    expect(row(e).totp_enc).toMatch(/^v1-2\./);
    // the next step, once it has come (a future step is not taken, ASVS V6.5.5)
    while (nowStep() <= st) await new Promise((r) => setTimeout(r, 1000));
    const b = new CapClient(url);
    await b.login(e, pw, { secondFactor: byTotp(s, nowStep()) });
    expect(row(e).totp_enc).toMatch(/^v1-2\./);
    await stop();
  });
});
