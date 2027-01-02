// Security keys as the second step of a master-password sign-in, against the
// real Worker with a software authenticator (ES256, "none" attestation).
// - adding and removing a key needs the master password again
// - with a key, the password alone gives no session; the key's signature does
// - a wrong key, a replayed or expired challenge, and the 6th wrong answer fail
// - the CLI / extension path: approve in a browser, collect by polling (once)
// - passkey-free accounts are unchanged; the recovery reset removes the keys
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, SecondFactorRequired, type SecondFactorHandler } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { SoftKey } from "./softkey.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "security key test master password, long enough";

/** Moves the recovery hold of `email` into the past (wrangler d1 execute on the local D1). */
function endHold(email: string) {
  execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--command",
      `UPDATE recovery_hold SET ready_at = ${Date.now() - 1000} WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
}
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

async function account() {
  const c = new CapClient(baseUrl);
  const email = `seckey-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

async function addKey(c: CapClient, email: string, key: SoftKey, name = "Test key") {
  const o = await c.securityKeyOptions(email, pw);
  await c.addSecurityKey(o.challengeId, key.create(o.options), name);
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

const touch = (key: SoftKey): SecondFactorHandler => async (step) => step.finish(key.get(step.options));

describe("security keys", () => {
  it("the second step says how the key is reached, never smart-card (Android reads no request with it)", async () => {
    const seen = async (transports?: string[]) => {
      const { c, email } = await account();
      const o = await c.securityKeyOptions(email, pw);
      const key = new SoftKey();
      const cred = key.create(o.options) as Json;
      if (transports) cred.response.transports = transports;
      else delete cred.response.transports;
      await c.addSecurityKey(o.challengeId, cred as never, "k");
      let got: unknown;
      await new CapClient(baseUrl).login(email, pw, { secondFactor: async (step) => {
        const o = step.options as Json;
        got = { transports: o.allowCredentials[0].transports, wider: o.wider ? o.wider.map((id: string) => id === o.allowCredentials[0].id) : undefined };
        return step.finish(key.get(step.options));
      } });
      return got;
    };
    expect(await seen(["usb", "smart-card", "nfc"])).toEqual({ transports: ["nfc", "usb"], wider: undefined });
    expect(await seen(["hybrid", "internal"])).toEqual({ transports: ["hybrid", "internal"], wider: undefined });
    // #4514: never recorded: asked as a key in the hand (a phone looks for its own passkeys first otherwise),
    // and named in `wider` so that the page can ask with every transport on a second try
    expect(await seen(["smart-card"])).toEqual({ transports: ["nfc", "usb"], wider: [true] });
    expect(await seen()).toEqual({ transports: ["nfc", "usb"], wider: [true] });
  });

  it("a YubiKey registered for opening the vault answers the second step too; this device's passkey does not (#4514)", async () => {
    const { c, email } = await account();
    const passkey = async (kind: "security_key" | undefined, attachment: string, transports: string[]) => {
      const ch = await c.passkeyRegistrationOptions(email, pw, kind);
      const key = new SoftKey(true);
      const cred = key.create(ch.options as Json);
      cred.authenticatorAttachment = attachment;
      cred.response.transports = transports;
      await c.addPasskey(ch.challenge_id, cred, crypto.getRandomValues(new Uint8Array(32)));
      return { key, id: cred.id as string };
    };
    const yubi = await passkey("security_key", "cross-platform", ["usb", "nfc", "smart-card"]);
    const own = await passkey(undefined, "platform", ["internal"]);
    // passkeys alone do not turn the second step on
    await new CapClient(baseUrl).login(email, pw);

    const second = new SoftKey();
    await addKey(c, email, second);
    let allow: Json[] = [];
    const b = new CapClient(baseUrl);
    const withYubi: SecondFactorHandler = async (step) => {
      allow = (step.options as Json).allowCredentials;
      return step.finish(yubi.key.get(step.options));
    };
    await b.login(email, pw, { secondFactor: withYubi });
    expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(allow).toHaveLength(2);
    expect(allow.find((a) => a.id === yubi.id)!.transports).toEqual(["nfc", "usb"]);
    expect(allow.some((a) => a.id === own.id)).toBe(false);
    // its counter moved on: a second sign-in works, and so does the key registered for this step
    await new CapClient(baseUrl).login(email, pw, { secondFactor: withYubi });
    await new CapClient(baseUrl).login(email, pw, { secondFactor: touch(second) });
    // this device's passkey and another account's YubiKey are refused
    expect(await status(new CapClient(baseUrl).login(email, pw, { secondFactor: touch(own.key) }))).toBe(401);
    const other = await account();
    await addKey(other.c, other.email, new SoftKey());
    expect(await status(new CapClient(baseUrl).login(other.email, pw, { secondFactor: touch(yubi.key) }))).toBe(401);
    // the approve page (another device) takes it as well
    const cli = new CapClient(baseUrl);
    await cli.login(email, pw, { secondFactor: async (step) => {
      const page = new CapClient(baseUrl);
      const info = await page.pendingSignIn(step.challengeId);
      await page.approveSignIn(step.challengeId, yubi.key.get(info.options as Json), step.match!);
      return step.poll();
    } });
    expect(cli.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // removed from the vault's keys: it no longer answers
    await c.deletePasskey(yubi.id, email, pw);
    expect(await status(new CapClient(baseUrl).login(email, pw, { secondFactor: touch(yubi.key) }))).toBe(401);
  });

  it("adding needs the master password; then the password alone is not enough", async () => {
    const { c, email } = await account();
    expect(await c.securityKeys()).toEqual([]);
    expect(await status(c.securityKeyOptions(email, "wrong password, but long enough"))).toBe(403);
    const key = new SoftKey();
    await addKey(c, email, key, "YubiKey 5");
    const keys = await c.securityKeys();
    expect(keys.map((k) => k.name)).toEqual(["YubiKey 5"]);
    // the same key twice is refused
    const again = await c.securityKeyOptions(email, pw);
    expect(again.options.excludeCredentials).toHaveLength(1);
    expect(await status(c.addSecurityKey(again.challengeId, key.create(again.options), "again"))).toBe(409);

    const b = new CapClient(baseUrl);
    await expect(b.login(email, pw)).rejects.toBeInstanceOf(SecondFactorRequired);
    expect(b.token).toBeNull();
    await b.login(email, pw, { secondFactor: touch(key) });
    expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((await b.sync()).items).toEqual([]);
    expect((await c.securityKeys())[0]!.last_used_at).toBeGreaterThan(0);
  });

  it("refuses another key, a replay and too many wrong answers", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    await addKey(c, email, key);
    const stranger = new SoftKey();
    const b = new CapClient(baseUrl);
    expect(await status(b.login(email, pw, { secondFactor: touch(stranger) }))).toBe(401);

    // a correct answer is used once
    let saved: Json | undefined;
    let id = "";
    await b.login(email, pw, {
      secondFactor: async (step) => {
        id = step.challengeId;
        saved = key.get(step.options);
        return step.finish(saved);
      },
    });
    const replay = await fetch(`${baseUrl}/api/login/2fa`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: id, credential: saved }) });
    expect(replay.status).toBe(400);

    // five wrong answers drop the pending sign-in: the right key comes too late
    await expect(
      b.login(email, pw, {
        secondFactor: async (step) => {
          for (let i = 0; i < 5; i++) await step.finish(stranger.get(step.options)).catch(() => {});
          return step.finish(key.get(step.options));
        },
      }),
    ).rejects.toMatchObject({ status: 400 });
  });

  it("CLI / extension path: approve in a browser, then collect by polling once", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    await addKey(c, email, key);
    const cli = new CapClient(baseUrl);
    let approveUrl = "";
    await cli.login(email, pw, {
      secondFactor: async (step) => {
        approveUrl = step.approveUrl;
        const id = step.challengeId;
        // before approval: still waiting
        const early = await fetch(`${baseUrl}/api/login/2fa`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: id }) });
        expect(early.status).toBe(202);
        // the approve page (another browser, no session)
        const page = new CapClient(baseUrl);
        const info = await page.pendingSignIn(id);
        expect(info.ua).toBeTypeOf("string");
        // number matching (audit T-29): the page gets three numbers, not which one is right
        expect(step.match).toBeGreaterThanOrEqual(10);
        expect(step.match).toBeLessThanOrEqual(99);
        expect(info.choices).toHaveLength(3);
        expect(info.choices).toContain(step.match);
        expect(JSON.stringify(info)).not.toMatch(/"match"/);
        expect(await status(page.approveSignIn(id, new SoftKey().get(info.options), step.match!))).toBe(401);
        await page.approveSignIn(id, key.get(info.options), step.match!);
        expect(await status(page.approveSignIn(id, key.get(info.options), step.match!))).toBe(404);
        return step.poll();
      },
    });
    expect(approveUrl).toMatch(/\/#approve=[A-Za-z0-9_-]{43}$/);
    expect(cli.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // collected once: the pending row is gone
    const id = approveUrl.split("=")[1];
    const twice = await fetch(`${baseUrl}/api/login/2fa`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: id }) });
    expect(twice.status).toBe(400);
  });

  it("number matching: no number or a wrong number is refused, the right key with the right number passes", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    await addKey(c, email, key);
    const cli = new CapClient(baseUrl);
    await cli.login(email, pw, {
      secondFactor: async (step) => {
        const id = step.challengeId;
        const page = new CapClient(baseUrl);
        const info = await page.pendingSignIn(id);
        const wrong = info.choices!.find((n) => n !== step.match)!;
        const approve = (body: Record<string, unknown>) =>
          fetch(`${baseUrl}/api/login/2fa/${id}/approve`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
        // the right key without a number, and with a wrong one: refused and not approved
        const none = await approve({ credential: key.get(info.options) });
        expect(none.status).toBe(401);
        expect(await none.json()).toEqual({ error: "wrong number" });
        expect((await approve({ credential: key.get(info.options), match: wrong })).status).toBe(401);
        expect((await approve({ credential: key.get(info.options), match: String(step.match) })).status).toBe(401);
        const early = await fetch(`${baseUrl}/api/login/2fa`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: id }) });
        expect(early.status).toBe(202);
        // the right number and the right key
        expect((await approve({ credential: key.get(info.options), match: step.match })).status).toBe(200);
        return step.poll();
      },
    });
    expect(cli.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("wrong numbers count as wrong answers: the 5th drops the pending sign-in", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    await addKey(c, email, key);
    const cli = new CapClient(baseUrl);
    await expect(
      cli.login(email, pw, {
        secondFactor: async (step) => {
          const id = step.challengeId;
          const info = await new CapClient(baseUrl).pendingSignIn(id);
          const wrong = info.choices!.find((n) => n !== step.match)!;
          for (let i = 0; i < 5; i++) {
            const r = await fetch(`${baseUrl}/api/login/2fa/${id}/approve`, {
              method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ credential: key.get(info.options), match: wrong }),
            });
            expect(r.status).toBe(401);
          }
          // gone: even the right number is too late
          const late = await fetch(`${baseUrl}/api/login/2fa/${id}/approve`, {
            method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ credential: key.get(info.options), match: step.match }),
          });
          expect(late.status).toBe(404);
          throw new Error("stopped");
        },
      }),
    ).rejects.toThrow("stopped");
  });

  it("removing needs the master password; then the password alone signs in again", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    await addKey(c, email, key);
    const [k] = await c.securityKeys();
    expect(await status(c.removeSecurityKey(k!.id, email, "wrong password, but long enough"))).toBe(403);
    await c.removeSecurityKey(k!.id, email, pw);
    expect(await c.securityKeys()).toEqual([]);
    const b = new CapClient(baseUrl);
    await b.login(email, pw);
    expect(b.token).toBeTruthy();
  });

  it("the recovery reset removes the keys (the way back when a key is lost)", async () => {
    const { c, email, recoveryCode } = await account();
    await addKey(c, email, new SoftKey());
    const newPw = "brand new master password after losing the key";
    const r = new CapClient(baseUrl);
    // ASVS V6.4.3: with the key lost and no backup code at hand, the recovery code works alone after a
    // 72-hour hold (the hold is moved into the past here; test/recovery-second.test.ts covers the rest)
    expect(await status(r.recover(email, recoveryCode, newPw, { hold: true }))).toBe(403);
    endHold(email);
    await r.recover(email, recoveryCode, newPw);
    const b = new CapClient(baseUrl);
    await b.login(email, newPw);
    expect(b.token).toBeTruthy();
    expect(await b.securityKeys()).toEqual([]);
  });

  it("needs a session to list or add keys", async () => {
    expect((await fetch(`${baseUrl}/api/security-keys`)).status).toBe(401);
    const o = await fetch(`${baseUrl}/api/security-keys/options`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(o.status).toBe(401);
    expect((await fetch(`${baseUrl}/api/login/2fa/${"a".repeat(43)}`)).status).toBe(404);
  });
});
