// An authenticator app (TOTP) and backup codes as the second step of a master-password sign-in,
// against the real Worker. (test/totp.test.ts is about TOTP codes kept in vault items: another thing.)
// - setting up needs the master password; the app is on only after its first code
// - with the app, the password alone gives no session; a code from the app does, once (no reuse)
// - a backup code works once; the second use of the same code is refused
// - the approve page (CLI / extension) takes a code too
// - turning the app off needs the master password; the recovery reset turns it off
import { createHmac } from "node:crypto";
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
    const backup = await c.enableTotp(code(setup.secret, nowStep()));
    expect(backup).toHaveLength(10);
    for (const b of backup) expect(b).toMatch(/^[a-km-np-z2-9]{5}-[a-km-np-z2-9]{5}$/);
    const s = await c.secondFactors();
    expect(s.totp).toBe(true);
    expect(s.backup_codes).toBe(10);

    const b = new CapClient(baseUrl);
    await expect(b.login(email, pw)).rejects.toBeInstanceOf(SecondFactorRequired);
    expect(b.token).toBeNull();
    await b.login(email, pw, { secondFactor: byCode("totp", () => code(setup.secret, nowStep() + 1)) });
    expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await b.sync()).items).toEqual([]);
  });

  it("the same code is not accepted twice, and a wrong code is refused", async () => {
    const { email, secret, enabledAt } = await withApp();
    const b = new CapClient(baseUrl);
    // the code that turned the app on is already used
    expect(await status(b.login(email, pw, { secondFactor: byCode("totp", () => code(secret, enabledAt)) }))).toBe(401);
    expect(await status(b.login(email, pw, { secondFactor: byCode("totp", () => "000000") }))).toBe(401);
    const used = code(secret, nowStep() + 1);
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

  it("the CLI / extension path: approve with a code on the approve page, then collect", async () => {
    const { email, secret } = await withApp();
    const cli = new CapClient(baseUrl);
    await cli.login(email, pw, {
      secondFactor: async (step) => {
        expect(step.options).toEqual({});
        const id = step.approveUrl.split("#approve=")[1]!;
        const page = new CapClient(baseUrl);
        const info = await page.pendingSignIn(id);
        expect(info.kinds).toEqual(["totp", "backup"]);
        expect(info.options).toBeUndefined();
        expect(await status(page.approveSignInCode(id, "totp", "123456"))).toBe(401);
        await page.approveSignInCode(id, "totp", code(secret, nowStep() + 1));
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
    const { email, recoveryCode } = await withApp();
    const newPw = "brand new master password after losing the phone";
    await new CapClient(baseUrl).recover(email, recoveryCode, newPw);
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
