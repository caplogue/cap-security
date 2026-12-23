// #1656: key-only mode. The password-wrapped vault key is dropped, so the master password alone opens
// nothing; two security keys (passkeys with PRF) or the paper recovery code do.
// Against the server with mail (relayUrl), so the owner's notices can be read.
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, KeyOnlyRequired, newRecoveryCode, toB64url } from "@cap/core";

const relayUrl = inject("relayUrl");
const fakeCfUrl = inject("fakeCfUrl");
const pw = "key only test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

let nextIp = 1;
let ip = "10.70.0.1";
const realFetch = globalThis.fetch;
globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
  const headers = new Headers(init.headers);
  if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", ip);
  return realFetch(input, { ...init, headers });
};

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("relayPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const accountRow = (email: string) => sql<{ key_only: number; wrapped_vk: string }>(`SELECT key_only, wrapped_vk FROM account WHERE email = '${email}'`)[0]!;

async function subjectsAndTexts(to: string): Promise<string[]> {
  const calls = (await (await realFetch(`${fakeCfUrl}/__calls`)).json()) as { path: string; body: { to: string; text: string } }[];
  return calls.filter((x) => x.path === "/relay/plain" && x.body?.to === to).map((x) => x.body.text);
}
async function mailed(to: string, words: string): Promise<boolean> {
  for (let i = 0; i < 20; i++) {
    if ((await subjectsAndTexts(to)).some((t) => t.includes(words))) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

// ---------- a software authenticator with user verification (create and get) ----------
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

class Key {
  readonly id = crypto.getRandomValues(new Uint8Array(16));
  /** what the authenticator's PRF gives for this account's salt (fixed per key here) */
  readonly prf = crypto.getRandomValues(new Uint8Array(32));
  private readonly priv: KeyObject;
  private readonly pub: Json;
  private count = 0;
  constructor(readonly kind: "security_key" | "platform" = "security_key") {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey;
    this.pub = publicKey.export({ format: "jwk" });
  }
  get b64id() {
    return toB64url(this.id);
  }
  private clientData(type: string, challenge: string) {
    return Buffer.from(JSON.stringify({ type, challenge, origin: new URL(relayUrl).origin, crossOrigin: false }));
  }
  private counter() {
    this.count++;
    return [(this.count >>> 24) & 255, (this.count >>> 16) & 255, (this.count >>> 8) & 255, this.count & 255];
  }
  create(options: Json): Json {
    const rpId = options.rp.id as string;
    const cose = new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, new Uint8Array(Buffer.from(this.pub.x, "base64url"))],
      [-3, new Uint8Array(Buffer.from(this.pub.y, "base64url"))],
    ]);
    const authData = new Uint8Array([...sha(rpId), 0x45, ...this.counter(), ...new Uint8Array(16), 0, this.id.length, ...this.id, ...cbor(cose)]);
    const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    const sk = this.kind === "security_key";
    return {
      id: this.b64id,
      rawId: this.b64id,
      type: "public-key",
      authenticatorAttachment: sk ? "cross-platform" : "platform",
      response: { clientDataJSON: toB64url(this.clientData("webauthn.create", options.challenge)), attestationObject: toB64url(new Uint8Array(att)), transports: sk ? ["nfc", "usb"] : ["internal"] },
      clientExtensionResults: {},
    };
  }
  get(options: Json): Json {
    const rpId = options.rpId as string;
    const cd = this.clientData("webauthn.get", options.challenge);
    const ad = new Uint8Array([...sha(rpId), 0x05, ...this.counter()]);
    const sig = sign("sha256", Buffer.concat([ad, sha(cd)]), this.priv);
    return {
      id: this.b64id,
      rawId: this.b64id,
      type: "public-key",
      response: { clientDataJSON: toB64url(cd), authenticatorData: toB64url(ad), signature: toB64url(new Uint8Array(sig)) },
      clientExtensionResults: {},
    };
  }
}

async function account() {
  ip = `10.70.${Math.floor(nextIp / 250)}.${(nextIp++ % 250) + 1}`;
  const email = `keyonly-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(relayUrl);
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}
async function addKey(c: CapClient, email: string, password: string, key: Key) {
  const ch = await c.passkeyRegistrationOptions(email, password, key.kind);
  await c.addPasskey(ch.challenge_id, key.create(ch.options as Json), key.prf);
}
/** Signs in with a passkey (as the web vault does): the PRF output opens the vault. */
async function passkeySignIn(email: string, key: Key): Promise<CapClient> {
  const c = new CapClient(relayUrl);
  const ch = await c.passkeyLoginOptions(email);
  expect(await c.loginWithPasskey(ch.challenge_id, key.get(ch.options as Json), key.prf)).toBe(true);
  return c;
}
/** Whether the client holds the vault key (the vault is open). */
function opened(c: CapClient): boolean {
  try {
    (c as unknown as { need(): unknown }).need();
    return true;
  } catch {
    return false;
  }
}
async function statusOf(p: Promise<unknown>): Promise<number | string> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof KeyOnlyRequired) return "key_only";
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

describe("key-only mode (#1656)", () => {
  it("is turned on only with two security keys, the recovery code and the master password", async () => {
    const { c, email, recoveryCode } = await account();
    // no keys, then one key, then a device passkey (not a security key): 409
    expect(await statusOf(c.enableKeyOnly(email, pw, recoveryCode))).toBe(409);
    await addKey(c, email, pw, new Key());
    await addKey(c, email, pw, new Key("platform"));
    expect(await statusOf(c.enableKeyOnly(email, pw, recoveryCode))).toBe(409);
    await addKey(c, email, pw, new Key());
    // a wrong recovery code, a wrong master password: 403; nothing sent: 400
    expect(await statusOf(c.enableKeyOnly(email, pw, newRecoveryCode().code))).toBe(403);
    expect(await statusOf(c.enableKeyOnly(email, "not the master password, long enough", recoveryCode))).toBe(403);
    const raw = await realFetch(`${relayUrl}/api/account/key-only`, { method: "POST", headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json", "cf-connecting-ip": ip }, body: "{}" });
    expect(raw.status).toBe(400);
    expect(accountRow(email).key_only).toBe(0);
    expect(accountRow(email).wrapped_vk.length).toBeGreaterThan(40);

    await c.enableKeyOnly(email, pw, recoveryCode);
    expect(accountRow(email)).toEqual({ key_only: 1, wrapped_vk: "" });
    expect(await c.keyOnly()).toBe(true);
    // #2462: the one-call status after an unlock says the same
    expect(await c.accountStatus()).toMatchObject({ keyOnly: true, verified: true });
    expect(await mailed(email, "Key-only mode was turned on")).toBe(true);
  });

  it("refuses the master password everywhere, keeps two keys, and opens with a key", async () => {
    const { c, email, recoveryCode } = await account();
    const [k1, k2, k3] = [new Key(), new Key(), new Key()];
    await addKey(c, email, pw, k1);
    await addKey(c, email, pw, k2);
    await c.enableKeyOnly(email, pw, recoveryCode);

    // sign-in with the right password: 403 with the mark (KeyOnlyRequired); a wrong one is still 401
    const other = new CapClient(relayUrl);
    expect(await statusOf(other.login(email, pw))).toBe("key_only");
    expect(await statusOf(new CapClient(relayUrl).login(email, "not the master password, long enough"))).toBe(401);
    // unlocking this device with the password: nothing to open
    c.lock();
    expect(await statusOf(c.unlock(email, pw))).toBe("key_only");

    // a security key opens it
    const byKey = await passkeySignIn(email, k1);
    expect(opened(byKey)).toBe(true);

    // a password change replaces the auth hash only: no password-wrapped key comes back
    const newPw = "a new key only master password, long enough";
    const fresh = new CapClient(relayUrl);
    // a password-unlocked client from before key-only mode can still change the password
    const before = await account();
    await addKey(before.c, before.email, pw, new Key());
    await addKey(before.c, before.email, pw, new Key());
    await before.c.enableKeyOnly(before.email, pw, before.recoveryCode);
    await before.c.changePassword(newPw);
    expect(accountRow(before.email)).toEqual({ key_only: 1, wrapped_vk: "" });
    expect(await statusOf(fresh.login(before.email, newPw))).toBe("key_only");
    // the device key cannot be turned on in key-only mode
    const k = (before.c as unknown as { keys: { ak: Uint8Array; kdf: Json } }).keys;
    const dk = await realFetch(`${relayUrl}/api/account/password`, {
      method: "POST",
      headers: { authorization: `Bearer ${before.c.token}`, "content-type": "application/json", "cf-connecting-ip": ip },
      body: JSON.stringify({ ak: toB64url(k.ak), new_ak: toB64url(k.ak), new_salt: toB64url(new Uint8Array(16)), new_kdf: k.kdf, new_wrapped_vk: toB64url(new Uint8Array([1, ...new Uint8Array(60)])), device_key: true }),
    });
    expect([dk.status, await dk.text()]).toEqual([409, expect.stringContaining("key_only")]);

    // removing a key that would leave fewer than two: 409; with a third key added, one can go
    const list = async () => (await byKey.listPasskeys()).passkeys;
    expect(await statusOf(byKey.deletePasskey(k2.b64id, email, pw))).toBe(409);
    await addKey(byKey, email, pw, k3);
    await byKey.deletePasskey(k2.b64id, email, pw);
    expect((await list()).map((p) => p.id).sort()).toEqual([k1.b64id, k3.b64id].sort());
    expect(await statusOf(byKey.deletePasskey(k3.b64id, email, pw))).toBe(409);
  });

  it("is turned off from a key-unlocked device, and the password opens the vault again", async () => {
    const { c, email, recoveryCode } = await account();
    const k1 = new Key();
    await addKey(c, email, pw, k1);
    await addKey(c, email, pw, new Key());
    await c.enableKeyOnly(email, pw, recoveryCode);
    const byKey = await passkeySignIn(email, k1);
    await byKey.disableKeyOnly(email, pw);
    expect(accountRow(email).key_only).toBe(0);
    expect(accountRow(email).wrapped_vk.length).toBeGreaterThan(40);
    expect(await mailed(email, "Key-only mode was turned off")).toBe(true);
    const back = new CapClient(relayUrl);
    await back.login(email, pw);
    expect(opened(back)).toBe(true);
  });

  it("ends with a recovery-code reset, and the owner is told", async () => {
    const { c, email, recoveryCode } = await account();
    await addKey(c, email, pw, new Key());
    await addKey(c, email, pw, new Key());
    await c.enableKeyOnly(email, pw, recoveryCode);
    const newPw = "after recovery master password, long enough";
    await new CapClient(relayUrl).recover(email, recoveryCode, newPw);
    expect(accountRow(email).key_only).toBe(0);
    expect(accountRow(email).wrapped_vk.length).toBeGreaterThan(40);
    expect(await mailed(email, "ended key-only mode")).toBe(true);
    const back = new CapClient(relayUrl);
    await back.login(email, newPw);
    expect(opened(back)).toBe(true);
  });
});
