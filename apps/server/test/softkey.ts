// A software authenticator (ES256, "none" attestation) for the security key tests
// (test/seckeys.test.ts, test/require-second.test.ts).
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { toB64url } from "@cap/core";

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

export class SoftKey {
  readonly id = crypto.getRandomValues(new Uint8Array(16));
  private readonly priv: KeyObject;
  private readonly pub: Json;
  private count = 0;
  /** uv: the authenticator says the user was verified (PIN), as unlocking the vault asks */
  constructor(private readonly uv = false) {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    this.priv = privateKey;
    this.pub = publicKey.export({ format: "jwk" });
  }
  private authData(rpId: string, flags: number, attested: boolean): Uint8Array {
    this.count++;
    if (this.uv) flags |= 0x04;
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
