// #5584: a registered device finishes a master-password sign-in with its own signature (no security key),
// against the real Worker. The device here is a software key (ECDSA P-256, like the Android Keystore's).
// - registered only by a sign-in that passed the real second step, with a proof that it holds the key
// - a registered device: master password + its signature, the key is not asked for
// - an unregistered device, no signature, another key's signature, a signature made for another sign-in,
//   and a removed device do not get in: the second step is still asked
// - the owner sees and removes devices; the recovery reset removes them
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, type LoginDevice, loginDeviceMessage, SecondFactorRequired, type SecondFactorHandler, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { SoftKey } from "./softkey.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "login device test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

/** Moves the recovery hold of `email` into the past (as test/seckeys.test.ts does). */
function endHold(email: string) {
  execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--command",
      `UPDATE recovery_hold SET ready_at = ${Date.now() - 1000} WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
}

/** A phone's key store: one key pair per account, the id the server gave it. `raw`: signatures as r‖s, not DER. */
class SoftDevice implements LoginDevice {
  name = "Test phone";
  made = 0;
  signed = 0;
  private keys = new Map<string, { priv: KeyObject; id: string | null }>();
  constructor(private readonly raw = false) {}
  async id(email: string) {
    return this.keys.get(email)?.id ?? null;
  }
  async sign(email: string, message: string) {
    const k = this.keys.get(email);
    if (!k) throw new Error("no key");
    this.signed++;
    return toB64url(new Uint8Array(sign("sha256", Buffer.from(message), { key: k.priv, dsaEncoding: this.raw ? "ieee-p1363" : "der" })));
  }
  async make(email: string) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.keys.set(email, { priv: privateKey, id: null });
    this.made++;
    return toB64url(new Uint8Array(publicKey.export({ type: "spki", format: "der" })));
  }
  async keep(email: string, id: string) {
    this.keys.get(email)!.id = id;
  }
}

async function account() {
  const c = new CapClient(baseUrl);
  const email = `logindev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  const key = new SoftKey();
  const o = await c.securityKeyOptions(email, pw);
  await c.addSecurityKey(o.challengeId, key.create(o.options), "Test key");
  return { c, email, key, recoveryCode };
}

const touch = (key: SoftKey): SecondFactorHandler => async (step) => step.finish(key.get(step.options));
const never: SecondFactorHandler = async () => {
  throw new Error("the second step was asked for");
};
const post = (body: Json) => fetch(`${baseUrl}/api/login/2fa`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const challengeOf = (step: { options: Record<string, unknown> }) => String((step.options as Json).challenge);

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

describe("registered devices (#5584)", () => {
  it("a device registered by a sign-in that passed the key signs in with the master password and its signature alone", async () => {
    for (const raw of [false, true]) {
      const { c, email, key } = await account();
      const phone = new SoftDevice(raw);
      expect(await c.loginDevices()).toEqual([]);
      // the first sign-in on the phone: the key is asked, and the phone is registered with that answer
      const a = new CapClient(baseUrl);
      await a.login(email, pw, { secondFactor: touch(key), device: phone });
      expect(a.token).toBeTruthy();
      const list = await c.loginDevices();
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ name: "Test phone", last_used_at: null });
      expect(await phone.id(email)).toBe(list[0]!.id);
      // from now on: no key
      const b = new CapClient(baseUrl);
      await b.login(email, pw, { secondFactor: never, device: phone });
      expect(b.token).toBeTruthy();
      expect(await b.securityKeys()).toHaveLength(1);
      expect(phone.made).toBe(1);
      expect((await c.loginDevices())[0]!.last_used_at).toBeGreaterThan(0);
    }
  });

  it("the master password alone, an unregistered device, no signature and another key's signature still need the second step", async () => {
    const { c, email, key } = await account();
    const phone = new SoftDevice();
    await new CapClient(baseUrl).login(email, pw, { secondFactor: touch(key), device: phone });
    const id = (await c.loginDevices())[0]!.id;

    // no device at all (a browser, the stolen password on someone's own machine)
    await expect(new CapClient(baseUrl).login(email, pw)).rejects.toBeInstanceOf(SecondFactorRequired);

    // another phone that was never registered: it is asked for the key (and a wrong key does not register it)
    const other = new SoftDevice();
    let asked = 0;
    expect(
      await status(
        new CapClient(baseUrl).login(email, pw, {
          device: other,
          secondFactor: async (step) => {
            asked++;
            return step.finish(new SoftKey().get(step.options));
          },
        }),
      ),
    ).toBe(401);
    expect(asked).toBe(1);
    expect(await c.loginDevices()).toHaveLength(1);

    // by hand against the pending sign-in: each of these is refused, and the key still finishes it
    const d = new CapClient(baseUrl);
    await d.login(email, pw, {
      secondFactor: async (step) => {
        const cid = step.challengeId;
        const text = loginDeviceMessage("sign-in", cid, challengeOf(step));
        await other.make(email);
        const refused = async (body: Json) => expect((await post({ challenge_id: cid, kind: "device", ...body })).status).toBe(401);
        await refused({ device_id: id }); // no signature
        await refused({ device_id: id, signature: await other.sign(email, text) }); // signed by a key the server does not know
        await refused({ device_id: toB64url(crypto.getRandomValues(new Uint8Array(32))), signature: await phone.sign(email, text) }); // an id that is not registered
        // the registered phone's proof of registration is not a sign-in
        await refused({ device_id: id, signature: await phone.sign(email, loginDeviceMessage("enroll", cid, challengeOf(step))) });
        return step.finish(key.get(step.options));
      },
    });
    expect(d.token).toBeTruthy();
  });

  it("a signature is good for its own sign-in only, and once", async () => {
    const { email, key } = await account();
    const phone = new SoftDevice();
    await new CapClient(baseUrl).login(email, pw, { secondFactor: touch(key), device: phone });
    const id = (await phone.id(email))!;
    let used: Json = {};
    const a = new CapClient(baseUrl);
    await a.login(email, pw, {
      secondFactor: async (step) => {
        used = { challenge_id: step.challengeId, kind: "device", device_id: id, signature: await phone.sign(email, loginDeviceMessage("sign-in", step.challengeId, challengeOf(step))) };
        const res = await post(used);
        expect(res.status).toBe(200);
        return (await res.json()) as never;
      },
    });
    expect(a.token).toBeTruthy();
    // the same answer again: that sign-in is over
    expect((await post(used)).status).toBe(400);
    // the same signature for a new sign-in: refused, the key still finishes it
    const b = new CapClient(baseUrl);
    await b.login(email, pw, {
      secondFactor: async (step) => {
        expect((await post({ ...used, challenge_id: step.challengeId })).status).toBe(401);
        return step.finish(key.get(step.options));
      },
    });
    expect(b.token).toBeTruthy();
  });

  it("registration needs the real second step and the proof; a removed device is asked for the key again", async () => {
    const { c, email, key } = await account();
    const phone = new SoftDevice();
    // a wrong proof (signed for another sign-in) registers nothing, and the sign-in itself still passes
    const a = new CapClient(baseUrl);
    await a.login(email, pw, {
      secondFactor: async (step) => {
        const publicKey = await phone.make(email);
        const res = await post({
          challenge_id: step.challengeId, credential: key.get(step.options),
          enroll_device: { public_key: publicKey, name: "x", signature: await phone.sign(email, loginDeviceMessage("enroll", "A".repeat(43), challengeOf(step))) },
        });
        expect(res.status).toBe(200);
        const body = (await res.json()) as Json;
        expect(body.device_id).toBeUndefined();
        return body as never;
      },
    });
    expect(await c.loginDevices()).toEqual([]);

    // registered properly, then removed by the owner
    await new CapClient(baseUrl).login(email, pw, { secondFactor: touch(key), device: phone });
    const [dev] = await c.loginDevices();
    expect(dev).toBeTruthy();
    // a registered device cannot register another one with its own signature as the answer
    const second = new SoftDevice();
    await new CapClient(baseUrl).login(email, pw, {
      secondFactor: async (step) => {
        const publicKey = await second.make(email);
        const res = await post({
          challenge_id: step.challengeId, kind: "device", device_id: dev!.id,
          signature: await phone.sign(email, loginDeviceMessage("sign-in", step.challengeId, challengeOf(step))),
          enroll_device: { public_key: publicKey, name: "second", signature: await second.sign(email, loginDeviceMessage("enroll", step.challengeId, challengeOf(step))) },
        });
        expect(res.status).toBe(200);
        return (await res.json()) as never;
      },
    });
    expect(await c.loginDevices()).toHaveLength(1);

    const stranger = new CapClient(baseUrl);
    await stranger.register(`logindev-x-${Date.now()}@example.test`, pw);
    // another account cannot remove it (this server gives a new account an enroll-only session: 401; a full session: 404)
    expect([401, 404]).toContain(await status(stranger.removeLoginDevice(dev!.id)));
    expect(await c.loginDevices()).toHaveLength(1);
    await c.removeLoginDevice(dev!.id);
    expect(await c.loginDevices()).toEqual([]);
    expect(await status(c.removeLoginDevice(dev!.id))).toBe(404);

    // the removed phone still has its key: the server does not list it, and its signature opens nothing
    let asked = 0;
    const b = new CapClient(baseUrl);
    await b.login(email, pw, {
      device: {
        name: phone.name, id: (e) => phone.id(e), sign: (e, m) => phone.sign(e, m), keep: async () => {},
        make: async () => {
          throw new Error("not again in this test");
        },
      },
      secondFactor: async (step) => {
        asked++;
        const res = await post({
          challenge_id: step.challengeId, kind: "device", device_id: dev!.id,
          signature: await phone.sign(email, loginDeviceMessage("sign-in", step.challengeId, challengeOf(step))),
        });
        expect(res.status).toBe(401);
        return step.finish(key.get(step.options));
      },
    });
    expect(asked).toBe(1);
    expect(b.token).toBeTruthy();
  });

  it("the recovery reset removes the registered devices with the keys", async () => {
    const { c, email, key, recoveryCode } = await account();
    const phone = new SoftDevice();
    await new CapClient(baseUrl).login(email, pw, { secondFactor: touch(key), device: phone });
    expect(await c.loginDevices()).toHaveLength(1);
    const r = new CapClient(baseUrl);
    expect(await status(r.recover(email, recoveryCode, pw + " new", { hold: true }))).toBe(403);
    endHold(email);
    await r.recover(email, recoveryCode, pw + " new");
    const again = new CapClient(baseUrl);
    await again.login(email, pw + " new");
    expect(await again.loginDevices()).toEqual([]);
  });
});
