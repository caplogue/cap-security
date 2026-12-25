// ASVS V6.4.3 (#1472): the recovery-code reset does not get round an enabled second step.
// - an account with an authenticator app: the recovery code alone is 403 at /start, and a bare
//   /api/recovery/reset is 403 too (nothing changes, the old password still signs in)
// - a wrong app code is 401; a right app code or a backup code lets the reset through
// - without either, `hold: true` starts a 72-hour hold (403 with hold_ready_at); before it ends
//   the code alone is still 403, after it the reset goes through and the hold row is gone
// - the cancel link's page is a button (GET changes nothing); POST cancels the hold
// - an account without a second step recovers with the code alone, as before
import { execFileSync } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, DEFAULT_KDF, deriveRecoveryAuthKey, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "recovery second step test master password, long enough";
const newPw = "a new master password after recovery, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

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
function totp(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const nowStep = () => Math.floor(Date.now() / 1000 / 30);

async function error(p: Promise<unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  try {
    await p;
    return { status: 0, body: {} };
  } catch (e) {
    if (e instanceof ApiError) return { status: e.status, body: e.body };
    throw e;
  }
}

async function account(withApp: boolean) {
  const c = new CapClient(baseUrl);
  const email = `recsec-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  if (!withApp) return { email, recoveryCode, secret: "", backup: [] as string[], step: 0 };
  const { secret } = await c.setupTotp(email, pw);
  const step = nowStep();
  const backup = await c.enableTotp(totp(secret, step));
  return { email, recoveryCode, secret, backup, step };
}

const signsIn = async (email: string, password: string) => {
  try {
    await new CapClient(baseUrl).login(email, password);
    return true;
  } catch {
    return false;
  }
};
const holdRow = (email: string) =>
  sql<{ ready_at: number | null; requested_at: number | null }>(
    `SELECT ready_at, requested_at FROM recovery_hold WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`,
  )[0];

describe("ASVS V6.4.3: recovery code and the second step", () => {
  it("with the app on, the recovery code alone is refused (start and a bare reset) and nothing changes", async () => {
    const a = await account(true);
    const e = await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw));
    expect(e.status).toBe(403);
    expect(e.body).toMatchObject({ error: "second factor required", totp: true, backup: true, hold_ready_at: null });
    // straight to /api/recovery/reset with only the recovery code (a well-formed body): 403
    const rak = toB64url(await deriveRecoveryAuthKey(a.recoveryCode));
    const blob = toB64url(new Uint8Array([1, ...crypto.getRandomValues(new Uint8Array(59))])); // a version-1 blob
    const r = await fetch(`${baseUrl}/api/recovery/reset`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: a.email, rak, new_ak: toB64url(new Uint8Array(32)), new_salt: toB64url(new Uint8Array(16)),
        new_kdf: DEFAULT_KDF, new_recovery_auth: toB64url(new Uint8Array(32)), new_wrapped_vk: blob,
        new_recovery_wrapped_vk: blob, key_gen: 0, items: [],
      }),
    });
    expect(r.status).toBe(403);
    expect(await r.json()).toMatchObject({ error: "second factor required" });
    expect(await signsIn(a.email, pw)).toBe(false); // the app is on: no session from the password alone…
    expect(sql(`SELECT 1 AS x FROM account WHERE email = '${a.email}' AND totp_enc IS NOT NULL`)).toHaveLength(1); // …and it is still on
    expect(holdRow(a.email)).toBeUndefined(); // no hold unless asked for
  });

  it("a wrong app code is 401; a right one lets the reset through", async () => {
    const a = await account(true);
    const wrong = totp(a.secret, a.step) === "000000" ? "111111" : "000000";
    expect((await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { totp: wrong }))).status).toBe(401);
    // the step used to turn the app on cannot be used again: wait for the next one
    while (nowStep() <= a.step) await new Promise((r) => setTimeout(r, 500));
    await new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { totp: totp(a.secret, nowStep()) });
    expect(await signsIn(a.email, newPw)).toBe(true); // the reset turned the app off
  }, 60_000);

  it("a backup code lets the reset through, once", async () => {
    const a = await account(true);
    const { recoveryCode: next } = await new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { backupCode: a.backup[0]! });
    expect(await signsIn(a.email, newPw)).toBe(true);
    expect(next).not.toBe(a.recoveryCode);
  });

  it("without either: a 72-hour hold, then the code alone works; the hold is gone after the reset", async () => {
    const a = await account(true);
    const before = Date.now();
    const e = await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { hold: true }));
    expect(e.status).toBe(403);
    const at = e.body.hold_ready_at as number;
    expect(at).toBeGreaterThanOrEqual(before + 72 * 3600_000);
    expect(at).toBeLessThanOrEqual(Date.now() + 72 * 3600_000);
    // asking again does not move the hold, and the code alone is still refused during it
    const again = await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { hold: true }));
    expect(again).toMatchObject({ status: 403, body: { hold_ready_at: at } });
    expect((await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw))).status).toBe(403);
    sql(`UPDATE recovery_hold SET ready_at = ${Date.now() - 1000} WHERE account_id = (SELECT id FROM account WHERE email = '${a.email}')`);
    await new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw);
    expect(await signsIn(a.email, newPw)).toBe(true);
    expect(holdRow(a.email)).toBeUndefined();
  });

  it("a hold whose open week passed is not a way in: the code alone is refused again", async () => {
    const a = await account(true);
    await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { hold: true }));
    sql(`UPDATE recovery_hold SET ready_at = ${Date.now() - 8 * 24 * 3600_000} WHERE account_id = (SELECT id FROM account WHERE email = '${a.email}')`);
    const e = await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw));
    expect(e).toMatchObject({ status: 403, body: { hold_ready_at: null } });
  });

  it("the cancel link: GET shows a button and changes nothing; POST cancels the hold", async () => {
    const a = await account(true);
    await error(new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw, { hold: true }));
    // the mailed token is only stored hashed: put a known one in its place
    const token = toB64url(crypto.getRandomValues(new Uint8Array(32)));
    const hash = createHash("sha256").update(token).digest("hex");
    sql(`UPDATE recovery_hold SET cancel_hash = '${hash}' WHERE account_id = (SELECT id FROM account WHERE email = '${a.email}')`);
    const page = await fetch(`${baseUrl}/cancel-recovery?t=${token}`);
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toContain("form-action 'self'");
    expect(page.headers.get("referrer-policy")).toBe("same-origin"); // #3365
    expect(await page.text()).toContain('<form method="post" action="/cancel-recovery">');
    expect(holdRow(a.email)?.ready_at).toBeTypeOf("number");
    const post = await fetch(`${baseUrl}/cancel-recovery`, { method: "POST", body: new URLSearchParams({ t: token }) });
    expect(post.status).toBe(200);
    expect(holdRow(a.email)).toBeUndefined();
    expect((await fetch(`${baseUrl}/cancel-recovery`, { method: "POST", body: new URLSearchParams({ t: token }) })).status).toBe(404);
    const gone = await fetch(`${baseUrl}/cancel-recovery?t=${toB64url(crypto.getRandomValues(new Uint8Array(32)))}`);
    expect(gone.status).toBe(404);
    expect(gone.headers.get("referrer-policy")).toBe("no-referrer"); // no form: as every other response
  });

  it("an account without a second step recovers with the code alone, as before", async () => {
    const a = await account(false);
    await new CapClient(baseUrl).recover(a.email, a.recoveryCode, newPw);
    expect(await signsIn(a.email, newPw)).toBe(true);
  });
});
