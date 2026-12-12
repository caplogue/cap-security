// An authenticator app (TOTP) and backup codes as the second step of a master-password sign-in,
// against the real Worker. (test/totp.test.ts is about TOTP codes kept in vault items: another thing.)
// - setting up needs the master password; the app is on only after its first code
// - with the app, the password alone gives no session; a code from the app does, once (no reuse)
// - a backup code works once; the second use of the same code is refused
// - the approve page (CLI / extension) takes a code too
// - turning the app off needs the master password; the recovery reset turns it off
import { execFileSync } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, SecondFactorRequired, type SecondFactorHandler } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "authenticator app test master password, long enough";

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
/** The app's code for a 30-second step (RFC 6238 with node:crypto, independent of the server's code). */
function code(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const nowStep = () => Math.floor(Date.now() / 1000 / 30);
/** A code of a step after `after` (the server takes the current step or the one before, never a future one, each once): waits for the next window. */
async function codeAfter(secret: string, after: number): Promise<string> {
  while (nowStep() <= after) await new Promise((r) => setTimeout(r, 500));
  return code(secret, nowStep());
}

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const storedCodes = (email: string): string[] =>
  JSON.parse(sql<{ backup_codes: string | null }>(`SELECT backup_codes FROM account WHERE email = '${email}'`)[0]!.backup_codes ?? "[]");
/** The form codes were stored in before 監査 T-25 (auth-kit hashCodes: SHA-256, no key). */
const legacyHash = (code: string) => createHash("sha256").update("rc:" + code.toLowerCase().replace(/[^a-z0-9]/g, "")).digest("base64url");

async function account() {
  const c = new CapClient(baseUrl);
  const email = `totp2-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

async function withApp() {
  const a = await account();
  const setup = await a.c.setupTotp(a.email, pw);
  const enabledAt = nowStep();
  const backup = await a.c.enableTotp(code(setup.secret, enabledAt));
  return { ...a, secret: setup.secret, backup, enabledAt };
}

const byCode = (kind: "totp" | "backup", value: () => string): SecondFactorHandler => async (step) => {
  expect(step.kinds).toContain(kind);
  return step.finishCode(kind, value());
};

describe("authenticator app (TOTP) as the second step", () => {
  it("setup needs the master password and the app's first code; then the code is asked at sign-in", async () => {
    const { c, email } = await account();
    expect(await c.secondFactors()).toEqual({ security_keys: 0, totp: false, totp_at: null, backup_codes: 0 });
    expect(await status(c.setupTotp(email, "wrong password, but long enough"))).toBe(403);
    const setup = await c.setupTotp(email, pw);
    expect(setup.secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(setup.otpauth).toContain(`secret=${setup.secret}`);
    // not on yet: the password alone still signs in
    const early = new CapClient(baseUrl);
    await early.login(email, pw);
    expect(early.token).toBeTruthy();
    // a wrong first code does not turn it on
    expect(await status(c.enableTotp(code(setup.secret, nowStep() + 5)))).toBe(400);
    const enabledAt = nowStep();
    const backup = await c.enableTotp(code(setup.secret, enabledAt));
    expect(backup).toHaveLength(10);
    for (const b of backup) expect(b).toMatch(/^[a-km-np-z2-9]{5}-[a-km-np-z2-9]{5}$/);
    const s = await c.secondFactors();
    expect(s.totp).toBe(true);
    expect(s.backup_codes).toBe(10);

    const b = new CapClient(baseUrl);
    await expect(b.login(email, pw)).rejects.toBeInstanceOf(SecondFactorRequired);
    expect(b.token).toBeNull();
    const next = await codeAfter(setup.secret, enabledAt);
    await b.login(email, pw, { secondFactor: byCode("totp", () => next) });
    expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await b.sync()).items).toEqual([]);
  });

  it("the same code is not accepted twice, and a wrong code is refused", async () => {
    const { email, secret, enabledAt } = await withApp();
    const b = new CapClient(baseUrl);
    // the code that turned the app on is already used
    expect(await status(b.login(email, pw, { secondFactor: byCode("totp", () => code(secret, enabledAt)) }))).toBe(401);
    expect(await status(b.login(email, pw, { secondFactor: byCode("totp", () => "000000") }))).toBe(401);
    // ASVS V6.5.5 (#1473): a code of the next window is refused
    expect(await status(b.login(email, pw, { secondFactor: byCode("totp", () => code(secret, nowStep() + 1)) }))).toBe(401);
    const used = await codeAfter(secret, enabledAt);
    await b.login(email, pw, { secondFactor: byCode("totp", () => used) });
    expect(b.token).toBeTruthy();
    const c2 = new CapClient(baseUrl);
    expect(await status(c2.login(email, pw, { secondFactor: byCode("totp", () => used) }))).toBe(401);
  });

  it("a backup code works once; the second use is refused", async () => {
    const { c, email, backup } = await withApp();
    const b = new CapClient(baseUrl);
    await b.login(email, pw, { secondFactor: byCode("backup", () => backup[0]!.toUpperCase()) });
    expect(b.token).toBeTruthy();
    expect((await c.secondFactors()).backup_codes).toBe(9);
    const again = new CapClient(baseUrl);
    expect(await status(again.login(email, pw, { secondFactor: byCode("backup", () => backup[0]!) }))).toBe(401);
    // the others still work (written without the dash)
    await again.login(email, pw, { secondFactor: byCode("backup", () => backup[1]!.replace("-", "")) });
    expect(again.token).toBeTruthy();
    // new codes replace the old ones (master password again)
    expect(await status(c.newBackupCodes(email, "wrong password, but long enough"))).toBe(403);
    const fresh = await c.newBackupCodes(email, pw);
    expect(fresh).toHaveLength(10);
    const third = new CapClient(baseUrl);
    expect(await status(third.login(email, pw, { secondFactor: byCode("backup", () => backup[2]!) }))).toBe(401);
    await third.login(email, pw, { secondFactor: byCode("backup", () => fresh[0]!) });
    expect(third.token).toBeTruthy();
  });

  it("監査 T-25: backup codes are stored as an HMAC keyed with the pepper, never as a plain SHA-256", async () => {
    const { c, email, backup } = await withApp();
    const stored = storedCodes(email);
    expect(stored).toHaveLength(10);
    for (const v of stored) expect(v).toMatch(/^h2:\d+:[A-Za-z0-9_-]{43}$/);
    for (const b of backup) expect(stored).not.toContain(legacyHash(b)); // a copy of the database cannot test codes without the pepper
    const fresh = await c.newBackupCodes(email, pw);
    const again = storedCodes(email);
    for (const v of again) expect(v).toMatch(/^h2:\d+:/);
    for (const b of fresh) expect(again).not.toContain(legacyHash(b));
  });

  it("監査 T-25: codes stored in the old SHA-256 form still work once each and are removed when used", async () => {
    const { c, email } = await withApp();
    const old = ["abcde-fghjk", "mnpqr-stuvw", "xyz23-45678"];
    sql(`UPDATE account SET backup_codes = '${JSON.stringify(old.map(legacyHash))}' WHERE email = '${email}'`);
    expect((await c.secondFactors()).backup_codes).toBe(3);
    const b = new CapClient(baseUrl);
    await b.login(email, pw, { secondFactor: byCode("backup", () => old[0]!.toUpperCase()) });
    expect(b.token).toBeTruthy();
    const left = storedCodes(email);
    expect(left).toEqual([legacyHash(old[1]!), legacyHash(old[2]!)]); // only the used one is gone; the rest stay as they were
    const again = new CapClient(baseUrl);
    expect(await status(again.login(email, pw, { secondFactor: byCode("backup", () => old[0]!) }))).toBe(401);
    await again.login(email, pw, { secondFactor: byCode("backup", () => old[1]!) });
    expect(again.token).toBeTruthy();
    // new codes replace them in the keyed form
    await c.newBackupCodes(email, pw);
    for (const v of storedCodes(email)) expect(v).toMatch(/^h2:\d+:/);
  });

  it("the CLI / extension path: approve with a code on the approve page, then collect", async () => {
    const { email, secret, enabledAt } = await withApp();
    const fresh = await codeAfter(secret, enabledAt);
    const cli = new CapClient(baseUrl);
    await cli.login(email, pw, {
      secondFactor: async (step) => {
        expect(step.options).toEqual({});
        const id = step.approveUrl.split("#approve=")[1]!;
        const page = new CapClient(baseUrl);
        const info = await page.pendingSignIn(id);
        expect(info.kinds).toEqual(["totp", "backup"]);
        expect(info.options).toBeUndefined();
        expect(info.choices).toContain(step.match);
        expect(await status(page.approveSignInCode(id, "totp", "123456", step.match!))).toBe(401);
        await page.approveSignInCode(id, "totp", fresh, step.match!);
        return step.poll();
      },
    });
    expect(cli.token).toBeTruthy();
  });

  it("turning the app off needs the master password; with nothing left the backup codes go too", async () => {
    const { c, email } = await withApp();
    expect(await status(c.removeTotp(email, "wrong password, but long enough"))).toBe(403);
    await c.removeTotp(email, pw);
    expect(await c.secondFactors()).toEqual({ security_keys: 0, totp: false, totp_at: null, backup_codes: 0 });
    const b = new CapClient(baseUrl);
    await b.login(email, pw);
    expect(b.token).toBeTruthy();
    expect(await status(c.newBackupCodes(email, pw))).toBe(400);
  });

  it("the recovery reset turns the app off (the way back when the phone is lost)", async () => {
    const { email, recoveryCode, backup } = await withApp();
    const newPw = "brand new master password after losing the phone";
    // ASVS V6.4.3: the recovery code alone is not enough while the app is on; a backup code is
    await new CapClient(baseUrl).recover(email, recoveryCode, newPw, { backupCode: backup[0]! });
    const b = new CapClient(baseUrl);
    await b.login(email, newPw);
    expect(b.token).toBeTruthy();
    expect((await b.secondFactors()).totp).toBe(false);
  });

  it("needs a session", async () => {
    expect((await fetch(`${baseUrl}/api/second-factor`)).status).toBe(401);
    for (const p of ["/api/totp/setup", "/api/totp/enable", "/api/totp/remove", "/api/backup-codes"]) {
      const r = await fetch(`${baseUrl}${p}`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      expect(r.status).toBe(401);
    }
  });
});
