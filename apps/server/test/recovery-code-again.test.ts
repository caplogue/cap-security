// #5864: the recovery code made again while signed in, for whoever no longer has the old one.
// - the master password (and, with a second step, that step) is asked; wrong answers count and end in 429
// - nothing changes until the new code is sent: the old code still starts a recovery before, not after
// - the new code starts a recovery and a full reset with it opens the same items
// - the vault key, items, passkeys, security keys, key-only mode and the other devices' sessions stay
// - an audit row and a mail to the account's address
import { createHash, createHmac, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, deriveRecoveryAuthKey, memoryDeviceKeys, newId, toB64url } from "@cap/core";

const relayUrl = inject("relayUrl");
const fakeCfUrl = inject("fakeCfUrl");
const pw = "recovery code again test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

let nextIp = 1;
let ip = "10.71.0.1";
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

async function mailed(to: string, words: string): Promise<boolean> {
  for (let i = 0; i < 20; i++) {
    const calls = (await (await realFetch(`${fakeCfUrl}/__calls`)).json()) as { path: string; body: { to: string; text: string } }[];
    if (calls.some((x) => x.path === "/relay/plain" && x.body?.to === to && x.body.text.includes(words))) return true;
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

async function account(opts: { deviceKey?: boolean } = {}) {
  ip = `10.71.${Math.floor(nextIp / 250)}.${(nextIp++ % 250) + 1}`;
  const email = `recode-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(relayUrl);
  if (opts.deviceKey) c.deviceKeys = memoryDeviceKeys();
  const { recoveryCode } = await c.register(email, pw, undefined, undefined, undefined, undefined, opts.deviceKey ? { deviceKey: true } : {});
  await c.login(email, pw);
  const id = newId();
  await c.putItem(id, 0, { title: "bank", password: "kept" });
  return { c, email, recoveryCode, id };
}

async function statusOf(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

/** What /api/recovery/start answers for this code: 200 (or 403 asking for the second step) = the code is right, 401 = not. */
async function startWith(email: string, code: string): Promise<number> {
  const rak = toB64url(await deriveRecoveryAuthKey(code));
  const r = await fetch(`${relayUrl}/api/recovery/start`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, rak }) });
  return r.status;
}

const counts = (email: string) =>
  sql<{ pk: number; sk: number; ses: number; items: number; vk: string; kg: number; ko: number; dk: number }>(
    `SELECT (SELECT COUNT(*) FROM passkey WHERE account_id = a.id) AS pk, (SELECT COUNT(*) FROM security_key WHERE account_id = a.id) AS sk,
       (SELECT COUNT(*) FROM session WHERE account_id = a.id) AS ses, (SELECT COUNT(*) FROM item WHERE vault_id = a.id) AS items,
       a.wrapped_vk AS vk, (SELECT key_gen FROM vault WHERE id = a.id) AS kg, a.key_only AS ko, a.device_key AS dk FROM account a WHERE a.email = '${email}'`,
  )[0]!;

const title = async (c: CapClient, id: string) => ((await c.sync()).items.find((i) => i.id === id)?.body as { password?: string } | undefined)?.password;

describe("the recovery code made again while signed in (#5864)", () => {
  it("replaces only the recovery code: the old one stops, the new one recovers, everything else stays", async () => {
    const { c, email, recoveryCode, id } = await account();
    const pk = new Key("platform");
    const ch = await c.passkeyRegistrationOptions(email, pw, pk.kind);
    await c.addPasskey(ch.challenge_id, pk.create(ch.options as Json), pk.prf);
    const other = new CapClient(relayUrl);
    await other.login(email, pw);
    const before = counts(email);

    // no second step on this account; a wrong password is 403
    expect(await c.recoveryCodeOptions(email, pw)).toEqual({ second: false, kinds: [] });
    expect(await statusOf(c.recoveryCodeOptions(email, "not the master password, long enough"))).toBe(403);
    const code = c.newRecoveryCode();
    expect(await statusOf(c.replaceRecoveryCode(email, "not the master password, long enough", code))).toBe(403);
    // the new code was made (and shown) but not yet confirmed: the old one is still the one that works
    expect(await startWith(email, recoveryCode)).toBe(200);
    expect(await startWith(email, code)).toBe(401);

    await c.replaceRecoveryCode(email, pw, code);
    expect(await startWith(email, recoveryCode)).toBe(401);
    expect(await startWith(email, code)).toBe(200);

    // the vault key, the items, the passkey and both devices' sessions are as they were
    expect(counts(email)).toEqual(before);
    expect(await title(c, id)).toBe("kept");
    expect(await title(other, id)).toBe("kept");
    const viaPasskey = new CapClient(relayUrl);
    const lo = await viaPasskey.passkeyLoginOptions(email);
    expect(await viaPasskey.loginWithPasskey(lo.challenge_id, pk.get(lo.options as Json), pk.prf)).toBe(true);
    expect(await title(viaPasskey, id)).toBe("kept");

    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'recovery_code_replaced' AND account_id = (SELECT id FROM account WHERE email = '${email}')`)[0]!.n).toBe(1);
    expect(await mailed(email, "A new recovery code was made for your account")).toBe(true);

    // the new code is a real way back: a full reset with it opens the same item under a new password
    const lost = new CapClient(relayUrl);
    const r = await lost.recover(email, code, "a new master password after the new code, long enough");
    expect(r.unlocked).toBe(true);
    expect(await title(lost, id)).toBe("kept");
  });

  it("asks for the authenticator app (or a backup code) on an account that has one", async () => {
    const { c, email, recoveryCode } = await account();
    const { secret } = await c.setupTotp(email, pw);
    const backup = await c.enableTotp(totp(secret, nowStep()));
    const o = await c.recoveryCodeOptions(email, pw);
    expect(o.second).toBe(true);
    expect(o.kinds).toEqual(["totp", "backup"]);
    const code = c.newRecoveryCode();
    // without the step: 403 and nothing changes; a wrong app code: 401
    expect(await statusOf(c.replaceRecoveryCode(email, pw, code))).toBe(403);
    expect(await statusOf(c.replaceRecoveryCode(email, pw, code, { totp: "000000" === totp(secret, nowStep()) ? "111111" : "000000" }))).toBe(401);
    expect(await startWith(email, recoveryCode)).toBe(403); // still the right code (it asks for the second step)
    // the app's code of this window was used to turn it on: the server takes a window once, so let this one count again
    sql(`UPDATE account SET totp_step = totp_step - 1 WHERE email = '${email}'`);
    await c.replaceRecoveryCode(email, pw, code, { totp: totp(secret, nowStep()) });
    expect(await startWith(email, recoveryCode)).toBe(401);
    expect(await startWith(email, code)).toBe(403);
    // a backup code does it too (and is used up)
    const third = c.newRecoveryCode();
    await c.replaceRecoveryCode(email, pw, third, { backupCode: backup[0]! });
    expect(await statusOf(c.replaceRecoveryCode(email, pw, c.newRecoveryCode(), { backupCode: backup[0]! }))).toBe(401);
    expect(await startWith(email, code)).toBe(401);
    expect(await startWith(email, third)).toBe(403);
    expect((await c.secondFactors()).totp).toBe(true);
  });

  it("asks for a touch of the security key, and keeps the key", async () => {
    const { c, email, recoveryCode, id } = await account();
    const key = new Key();
    const so = await c.securityKeyOptions(email, pw);
    await c.addSecurityKey(so.challengeId, key.create(so.options), "Test key");
    const before = counts(email);
    const code = c.newRecoveryCode();
    const o = await c.recoveryCodeOptions(email, pw);
    expect(o.second).toBe(true);
    expect(o.kinds).toContain("security_key");
    expect(o.challengeId).toBeTruthy();
    // another key's touch: 401; the challenge is used once
    const stranger = new Key();
    expect(await statusOf(c.replaceRecoveryCode(email, pw, code, { challengeId: o.challengeId, credential: stranger.get(o.options as Json) }))).toBe(401);
    expect(await startWith(email, recoveryCode)).toBe(403);
    const o2 = await c.recoveryCodeOptions(email, pw);
    const touch = key.get(o2.options as Json);
    await c.replaceRecoveryCode(email, pw, code, { challengeId: o2.challengeId, credential: touch });
    expect(await statusOf(c.replaceRecoveryCode(email, pw, c.newRecoveryCode(), { challengeId: o2.challengeId, credential: touch }))).toBe(401);
    expect(await startWith(email, recoveryCode)).toBe(401);
    expect(await startWith(email, code)).toBe(403);
    expect(counts(email)).toEqual(before);
    // the key still finishes a sign-in
    const again = new CapClient(relayUrl);
    await again.login(email, pw, { secondFactor: async (step) => step.finish(key.get(step.options as Json)) });
    expect(await title(again, id)).toBe("kept");
  });

  it("works in key-only mode and with a device key, and leaves both on", async () => {
    // key-only: two security keys as passkeys, the vault opened with one of them
    const { c, email, recoveryCode, id } = await account();
    const k1 = new Key(), k2 = new Key();
    for (const k of [k1, k2]) {
      const ch = await c.passkeyRegistrationOptions(email, pw, k.kind);
      await c.addPasskey(ch.challenge_id, k.create(ch.options as Json), k.prf);
    }
    await c.enableKeyOnly(email, pw, recoveryCode);
    const opened = new CapClient(relayUrl);
    const lo = await opened.passkeyLoginOptions(email);
    expect(await opened.loginWithPasskey(lo.challenge_id, k1.get(lo.options as Json), k1.prf)).toBe(true);
    const before = counts(email);
    expect(before.ko).toBe(1);
    const code = opened.newRecoveryCode();
    await opened.replaceRecoveryCode(email, pw, code);
    expect(counts(email)).toEqual(before);
    expect(await startWith(email, recoveryCode)).toBe(401);
    expect(await startWith(email, code)).toBe(200);
    expect(await title(opened, id)).toBe("kept");

    // a device key (the emergency kit): the password's proof is made with it, the setting stays
    const d = await account({ deviceKey: true });
    const dBefore = counts(d.email);
    expect(dBefore.dk).toBe(1);
    const dCode = d.c.newRecoveryCode();
    await d.c.replaceRecoveryCode(d.email, pw, dCode);
    expect(counts(d.email)).toEqual(dBefore);
    expect(await startWith(d.email, d.recoveryCode)).toBe(401);
    expect(await startWith(d.email, dCode)).toBe(200);
  });

  it("counts wrong master passwords and stops them with 429", async () => {
    const { c, email, recoveryCode } = await account();
    const seen: number[] = [];
    for (let i = 0; i < 14; i++) seen.push(await statusOf(c.recoveryCodeOptions(email, `wrong master password number ${i}, long enough`)));
    expect(seen.slice(0, 5).every((s) => s === 403)).toBe(true);
    expect(seen).toContain(429);
    // the right password is refused too while the limit holds, and the old code still works
    expect(await statusOf(c.replaceRecoveryCode(email, pw, c.newRecoveryCode()))).toBe(429);
    expect(await startWith(email, recoveryCode)).toBe(200);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'recovery_code_replace_fail' AND account_id = (SELECT id FROM account WHERE email = '${email}')`)[0]!.n).toBeGreaterThan(4);
  });
});
