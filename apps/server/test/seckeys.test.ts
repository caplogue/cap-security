// Security keys as the second step of a master-password sign-in, against the
// real Worker with a software authenticator (ES256, "none" attestation).
// - adding and removing a key needs the master password again
// - with a key, the password alone gives no session; the key's signature does
// - a wrong key, a replayed or expired challenge, and the 6th wrong answer fail
// - the CLI / extension path: approve in a browser, collect by polling (once)
// - passkey-free accounts are unchanged; the recovery reset removes the keys
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, SecondFactorRequired, type SecondFactorHandler, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "security key test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

// ---------- minimal CBOR (maps, ints, text, bytes) ----------
function head(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n];
  if (n < 256) return [(major << 5) | 24, n];
  return [(major << 5) | 25, n >> 8, n & 255];
}
function cbor(v: unknown): number[] {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = [...Buffer.from(v)];
    return [...head(3, b.length), ...b];
  }
  if (v instanceof Uint8Array) return [...head(2, v.length), ...v];
  const entries = v instanceof Map ? [...v.entries()] : Object.entries(v as object);
  return [...head(5, entries.length), ...entries.flatMap(([k, x]) => [...cbor(k), ...cbor(x)])];
}

const sha = (b: Uint8Array | string) => new Uint8Array(createHash("sha256").update(b).digest());
const b64 = (b: Uint8Array) => toB64url(b);

class SoftKey {
  readonly id = crypto.getRandomValues(new Uint8Array(16));
  private readonly priv: KeyObject;
  private readonly pub: Json;
  private count = 0;
  constructor() {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey;
    this.pub = publicKey.export({ format: "jwk" });
  }
  private authData(rpId: string, flags: number, attested: boolean): Uint8Array {
    this.count++;
    const parts = [...sha(rpId), flags, (this.count >>> 24) & 255, (this.count >>> 16) & 255, (this.count >>> 8) & 255, this.count & 255];
    if (attested) {
      const cose = new Map<number, unknown>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, new Uint8Array(Buffer.from(this.pub.x, "base64url"))],
        [-3, new Uint8Array(Buffer.from(this.pub.y, "base64url"))],
      ]);
      parts.push(...new Uint8Array(16), 0, this.id.length, ...this.id, ...cbor(cose));
    }
    return new Uint8Array(parts);
  }
  // the server names its relying party in the options; the origin is that host over https
  private client(type: string, challenge: string, rpId: string): Uint8Array {
    return new Uint8Array(Buffer.from(JSON.stringify({ type, challenge, origin: `https://${rpId}`, crossOrigin: false })));
  }
  create(options: Json): Json {
    const rpId = options.rp.id as string;
    const clientData = this.client("webauthn.create", options.challenge, rpId);
    const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", this.authData(rpId, 0x41, true)]]));
    return {
      id: b64(this.id),
      rawId: b64(this.id),
      type: "public-key",
      response: { clientDataJSON: b64(clientData), attestationObject: b64(new Uint8Array(att)), transports: ["usb"] },
      clientExtensionResults: {},
    };
  }
  get(options: Json): Json {
    const rpId = options.rpId as string;
    const clientData = this.client("webauthn.get", options.challenge, rpId);
    const ad = this.authData(rpId, 0x01, false);
    const sig = sign("sha256", Buffer.concat([ad, sha(clientData)]), this.priv);
    return {
      id: b64(this.id),
      rawId: b64(this.id),
      type: "public-key",
      response: { clientDataJSON: b64(clientData), authenticatorData: b64(ad), signature: b64(new Uint8Array(sig)) },
      clientExtensionResults: {},
    };
  }
}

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
        expect(await status(page.approveSignIn(id, new SoftKey().get(info.options)))).toBe(401);
        await page.approveSignIn(id, key.get(info.options));
        expect(await status(page.approveSignIn(id, key.get(info.options)))).toBe(404);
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
