// Audit T-11: the recovery reset signs out everywhere and removes passkeys and remote MCP
// tokens; a password change removes the MCP tokens (passkeys stay: the VK is unchanged).
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "recovery revoke test master password, long enough";
const newPw = "recovery revoke test new master password, long";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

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
  get(options: Json): Json {
    const rpId = options.rpId as string;
    const clientData = this.client("webauthn.get", options.challenge, rpId);
    const ad = this.authData(rpId, 0x05, false); // user present + verified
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

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 200;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

const mcpStatus = async (token: string) =>
  (
    await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    })
  ).status;

async function account() {
  const c = new CapClient(baseUrl);
  const email = `recrevoke-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

async function passkeyLogin(email: string, key: SoftKey): Promise<number> {
  const p = new CapClient(baseUrl);
  const ch = await p.passkeyLoginOptions(email);
  return status(p.loginWithPasskey(ch.challenge_id, key.get(ch.options as Json), null));
}

describe("recovery and password change revoke the old ways in (audit T-11)", () => {
  it("recovery: old passkey login 401, old MCP token 401, every session signed out", async () => {
    const { c, email, recoveryCode } = await account();
    const key = new SoftKey();
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    expect(await passkeyLogin(email, key)).toBe(200);
    const { token } = await c.createMcpToken("agent", email, pw);
    expect(await mcpStatus(token)).toBe(200);
    const other = new CapClient(baseUrl);
    await other.login(email, pw);
    expect(await status(c.listMcpTokens())).toBe(200);

    const r = new CapClient(baseUrl);
    await r.recover(email, recoveryCode, newPw);

    expect(await passkeyLogin(email, key)).toBe(401);
    expect(await mcpStatus(token)).toBe(401);
    expect(await status(c.listMcpTokens())).toBe(401);
    expect(await status(other.listMcpTokens())).toBe(401);
    // the new password signs in, and nothing is left to list
    await r.login(email, newPw);
    expect((await r.listPasskeys()).passkeys).toEqual([]);
    expect((await r.listMcpTokens()).tokens).toEqual([]);
  });

  it("password change: old MCP token 401, other sessions signed out, passkey kept", async () => {
    const { c, email } = await account();
    const key = new SoftKey();
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    const { token } = await c.createMcpToken("agent", email, pw);
    expect(await mcpStatus(token)).toBe(200);
    const other = new CapClient(baseUrl);
    await other.login(email, pw);

    await c.changePassword(newPw);

    expect(await mcpStatus(token)).toBe(401);
    expect(await status(other.listMcpTokens())).toBe(401);
    expect((await c.listMcpTokens()).tokens).toEqual([]);
    expect((await c.listPasskeys()).passkeys).toHaveLength(1);
    expect(await passkeyLogin(email, key)).toBe(200);
  });
});
