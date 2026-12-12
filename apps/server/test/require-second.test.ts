// REQUIRE_SECOND_FACTOR (ASVS V6.3.3, #1470) against the real Worker, on a server with "hardware" (ASVS L3).
// - an account without a second step: the master password alone gives an enroll-only session
//   (second_factor_setup), which can add a security key and nothing in the vault
// - once a key is on, the sign-in asks for it (second_factor) and the key gives a full session
// - "hardware": the authenticator app does not count. An account with only the app still gets an
//   enroll-only session, and with a key too the app's code is not taken (backup codes still are)
import { createHmac } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, SecondFactorRequired, SecondFactorSetupRequired, type SecondFactorHandler } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { SoftKey } from "./softkey.ts";

spreadIps();
const url = inject("mfaUrl");
const pw = "required second step test master password, long enough";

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
/** The app's code for a 30-second step (RFC 6238 with node:crypto). */
function code(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const nowStep = () => Math.floor(Date.now() / 1000 / 30);

async function status(p: Promise<unknown>): Promise<number | string> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    if (e instanceof Error) return e.constructor.name;
    throw e;
  }
}

/** A new account signed in with the password only: the enroll-only session. */
async function enrolling() {
  const c = new CapClient(url);
  const email = `req2-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  let setup: SecondFactorSetupRequired | null = null;
  try {
    await c.login(email, pw);
  } catch (e) {
    if (e instanceof SecondFactorSetupRequired) setup = e;
    else throw e;
  }
  expect(setup?.kinds).toEqual(["security_key"]);
  return { c, email };
}

const touch = (key: SoftKey): SecondFactorHandler => async (step) => step.finish(key.get(step.options));

describe("REQUIRE_SECOND_FACTOR=hardware", () => {
  it("the password alone answers second_factor_setup with an enroll-only session, never a vault session", async () => {
    const { c: e } = await enrolling();
    // the vault and everything else: 403
    expect(await status(e.emergencyAccess())).toBe(403);
    expect(await status(e.supportList())).toBe(403);
    // setting up a second step: allowed
    expect(await e.secondFactors()).toMatchObject({ security_keys: 0, totp: false });
    expect(await e.securityKeys()).toEqual([]);
    await e.logout();
  });

  it("a key added in the enroll-only session is asked for at the next sign-in and gives a full session", async () => {
    const { c, email } = await enrolling();
    const key = new SoftKey();
    const o = await c.securityKeyOptions(email, pw);
    await c.addSecurityKey(o.challengeId, key.create(o.options), "YubiKey");
    // still enroll-only until signing in again
    expect(await status(c.emergencyAccess())).toBe(403);
    await c.logout();

    const b = new CapClient(url);
    expect(await status(b.login(email, pw))).toBe(SecondFactorRequired.name);
    const f = new CapClient(url);
    await f.login(email, pw, { secondFactor: touch(key) });
    expect(await f.emergencyAccess()).toMatchObject({ trusted: [], trustedBy: [] });
  });

  it("the authenticator app does not count: still enroll-only, and its code is refused next to a key", async () => {
    const { c, email } = await enrolling();
    const setup = await c.setupTotp(email, pw);
    const backup = await c.enableTotp(code(setup.secret, nowStep()));
    expect(backup).toHaveLength(10);
    await c.logout();
    // only the app: the password still gives an enroll-only session
    const again = new CapClient(url);
    expect(await status(again.login(email, pw))).toBe(SecondFactorSetupRequired.name);
    const key = new SoftKey();
    const o = await again.securityKeyOptions(email, pw);
    await again.addSecurityKey(o.challengeId, key.create(o.options), "Key");
    await again.logout();

    // with a key: the second step offers the key and backup codes, not the app
    const d = new CapClient(url);
    let kinds: string[] = [];
    const appCode: SecondFactorHandler = async (step) => {
      kinds = step.kinds;
      return step.finishCode("totp", code(setup.secret, nowStep()));
    };
    expect(await status(d.login(email, pw, { secondFactor: appCode }))).toBe(401);
    expect(kinds).toEqual(["security_key", "backup"]);
    // a backup code still works (the way back when the key is lost)
    const e = new CapClient(url);
    await e.login(email, pw, { secondFactor: async (step) => step.finishCode("backup", backup[0]!) });
    expect(await e.emergencyAccess()).toMatchObject({ trusted: [] });
  });
});
