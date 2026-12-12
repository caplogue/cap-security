// Adding or removing a passkey asks for the master password again (audit T-04).
// A session token alone cannot plant a passkey (which would unlock the vault
// for whoever holds it) or remove the owner's: the three routes check ak
// (no ak = 400, wrong ak = 403 with an audit row), the right ak works as before.
import { execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "passkey reauth test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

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
    const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", this.authData(rpId, 0x45, true)]]));
    return {
      id: b64(this.id),
      rawId: b64(this.id),
      type: "public-key",
      response: { clientDataJSON: b64(clientData), attestationObject: b64(new Uint8Array(att)), transports: ["usb"] },
      clientExtensionResults: {},
    };
  }
}

async function account() {
  const c = new CapClient(baseUrl);
  const email = `pkreauth-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

/** A raw call with the session only (what a stolen token can do). */
async function raw(c: CapClient, method: string, path: string, body: Json = {}): Promise<number> {
  const r = await fetch(baseUrl + path, { method, headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.status;
}

const wrongAk = () => toB64url(crypto.getRandomValues(new Uint8Array(32)));
const auditKinds = (email: string) =>
  sql<{ kind: string }>(`SELECT kind FROM audit WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`).map((r) => r.kind);

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

describe("passkeys need the master password again", () => {
  it("adding: no ak 400, wrong ak 403 (audited), right ak adds", async () => {
    const { c, email } = await account();
    expect(await raw(c, "POST", "/api/passkeys/register/options")).toBe(400);
    expect(await raw(c, "POST", "/api/passkeys/register/options", { ak: wrongAk() })).toBe(403);
    expect(await raw(c, "POST", "/api/passkeys/register/verify", { challenge_id: "x".repeat(43) })).toBe(400);
    expect(await raw(c, "POST", "/api/passkeys/register/verify", { challenge_id: "x".repeat(43), ak: wrongAk() })).toBe(403);
    expect(await status(c.passkeyRegistrationOptions(email, "wrong password, but long enough"))).toBe(403);
    expect(auditKinds(email).filter((k) => k === "passkey_add_fail").length).toBeGreaterThanOrEqual(3);

    // a challenge got with the password cannot be finished with the session alone
    const key0 = new SoftKey();
    const ch0 = await c.passkeyRegistrationOptions(email, pw);
    expect(await raw(c, "POST", "/api/passkeys/register/verify", { challenge_id: ch0.challenge_id, credential: key0.create(ch0.options as Json), wrapped_vk: "A".repeat(100) })).toBe(400);
    expect((await c.listPasskeys()).passkeys).toEqual([]);

    const key = new SoftKey();
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    expect((await c.listPasskeys()).passkeys).toHaveLength(1);
    expect(auditKinds(email)).toContain("passkey_add");
  });

  it("removing: no ak 400, wrong ak 403 (audited), right ak removes", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    const [pk] = (await c.listPasskeys()).passkeys;
    const path = `/api/passkeys/${encodeURIComponent(pk!.id)}`;
    expect(await raw(c, "DELETE", path)).toBe(400);
    expect(await raw(c, "DELETE", path, { ak: wrongAk() })).toBe(403);
    expect(auditKinds(email)).toContain("passkey_remove_fail");
    expect((await c.listPasskeys()).passkeys).toHaveLength(1);
    expect(await status(c.deletePasskey(pk!.id, email, "wrong password, but long enough"))).toBe(403);
    await c.deletePasskey(pk!.id, email, pw);
    expect((await c.listPasskeys()).passkeys).toEqual([]);
    expect(auditKinds(email)).toContain("passkey_remove");
  });
});

// #1655: a YubiKey registered to unlock the vault is kept apart from this device's own authenticator.
describe("passkey kind (this device or a security key)", () => {
  it("asks for a cross-platform key when adding a security key, and stores kind and transports", async () => {
    const { c, email } = await account();
    const ch = await c.passkeyRegistrationOptions(email, pw, "security_key");
    const o = ch.options as Json;
    expect(o.authenticatorSelection).toMatchObject({ authenticatorAttachment: "cross-platform", residentKey: "preferred", userVerification: "required" });
    expect(o.hints).toEqual(["security-key"]);
    const cred = new SoftKey().create(o);
    cred.authenticatorAttachment = "cross-platform";
    cred.response.transports = ["usb", "nfc", "bogus"];
    await c.addPasskey(ch.challenge_id, cred, crypto.getRandomValues(new Uint8Array(32)));
    const rows = sql<{ kind: string; transports: string }>(
      `SELECT kind, transports FROM passkey WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`,
    );
    expect(rows).toEqual([{ kind: "security_key", transports: '["nfc","usb"]' }]);

    // a plain "Add a passkey" does not narrow the authenticator
    const ch2 = await c.passkeyRegistrationOptions(email, pw);
    expect((ch2.options as Json).authenticatorSelection.authenticatorAttachment).toBeUndefined();
    expect((ch2.options as Json).hints ?? []).toEqual([]);
  });

  it("lists this device's passkey and the security key with their kind", async () => {
    const { c, email } = await account();
    const ch1 = await c.passkeyRegistrationOptions(email, pw);
    const own = new SoftKey().create(ch1.options as Json);
    own.authenticatorAttachment = "platform";
    own.response.transports = ["internal"];
    await c.addPasskey(ch1.challenge_id, own, crypto.getRandomValues(new Uint8Array(32)));
    const ch2 = await c.passkeyRegistrationOptions(email, pw, "security_key");
    const yk = new SoftKey().create(ch2.options as Json);
    yk.authenticatorAttachment = "cross-platform";
    yk.response.transports = ["usb"];
    await c.addPasskey(ch2.challenge_id, yk, crypto.getRandomValues(new Uint8Array(32)));
    // a phone over QR (hybrid) is not a security key
    const ch3 = await c.passkeyRegistrationOptions(email, pw);
    const phone = new SoftKey().create(ch3.options as Json);
    phone.authenticatorAttachment = "cross-platform";
    phone.response.transports = ["hybrid", "internal"];
    await c.addPasskey(ch3.challenge_id, phone, crypto.getRandomValues(new Uint8Array(32)));

    const list = (await c.listPasskeys()).passkeys;
    expect(list.map((p) => [p.id, p.kind, p.transports])).toEqual([
      [own.id, "platform", ["internal"]],
      [yk.id, "security_key", ["usb"]],
      [phone.id, "platform", ["hybrid", "internal"]],
    ]);
    // rows from before migration 0054 read as this device's passkey
    sql(`UPDATE passkey SET transports = '' WHERE credential_id = '${own.id}'`);
    expect((await c.listPasskeys()).passkeys[0]).toMatchObject({ id: own.id, kind: "platform", transports: [] });
  });
});
