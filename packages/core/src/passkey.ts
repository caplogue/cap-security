// A software WebAuthn authenticator for site passkeys kept in the vault (v0.6).
// The key pair is ES256 (ECDSA P-256 + SHA-256) made with WebCrypto; the
// private key lives only inside an encrypted item body. This file builds the
// byte formats WebAuthn needs (CBOR, authenticator data, client data); the
// signatures are WebCrypto's. The caller (the browser extension) decides the
// origin and rpId from the tab URL and must never take them from the page.
import { type Bytes, concat, fromB64url, randomBytes, toB64url, utf8 } from "./encoding.ts";

const subtle = () => globalThis.crypto.subtle;
const ES256 = -7;
const EC = { name: "ECDSA", namedCurve: "P-256" } as const;

// ---------- CBOR (only what WebAuthn needs: maps, ints, byte and text strings) ----------

type Cbor = number | string | Uint8Array | Map<Cbor, Cbor> | Record<string, unknown>;

function head(major: number, n: number): Bytes {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  return Uint8Array.of((major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}

export function cborEncode(v: Cbor): Bytes {
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new Error("CBOR: integers only");
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === "string") {
    const b = utf8(v);
    return concat(head(3, b.length), b);
  }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  const entries: [Cbor, Cbor][] = v instanceof Map ? [...v.entries()] : (Object.entries(v) as [Cbor, Cbor][]);
  return concat(head(5, entries.length), ...entries.flatMap(([k, x]) => [cborEncode(k), cborEncode(x)]));
}

// ---------- helpers ----------

const sha256 = async (b: Uint8Array): Promise<Bytes> => new Uint8Array(await subtle().digest("SHA-256", b as Bytes));

const u32 = (n: number) => Uint8Array.of((n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);

/** Flags: user present, user verified (the extension's approval after unlock), backup eligible + state (synced). */
const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40 } as const;
const BASE_FLAGS = FLAGS.UP | FLAGS.UV | FLAGS.BE | FLAGS.BS;

/** All zeros: this authenticator makes no attestation claim. */
const AAGUID = new Uint8Array(16);

/** Raw r ∥ s (WebCrypto) → ASN.1 DER (what WebAuthn's ES256 signatures use). */
export function rawToDer(raw: Uint8Array): Bytes {
  if (raw.length !== 64) throw new Error("ES256 signature must be 64 bytes");
  const int = (x: Uint8Array) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i++;
    let v = x.subarray(i);
    if (v[0]! & 0x80) v = concat(Uint8Array.of(0), v);
    return concat(Uint8Array.of(0x02, v.length), v);
  };
  const body = concat(int(raw.subarray(0, 32)), int(raw.subarray(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
}

export interface ClientData {
  type: "webauthn.create" | "webauthn.get";
  challenge: string;
  origin: string;
  crossOrigin: false;
}

/** Exactly the field order browsers use. */
export const clientDataJson = (d: ClientData): Bytes =>
  utf8(JSON.stringify({ type: d.type, challenge: d.challenge, origin: d.origin, crossOrigin: d.crossOrigin }));

// ---------- the passkey as stored in an item body ----------

export interface StoredPasskey {
  /** credential id, base64url */
  credentialId: string;
  rpId: string;
  /** user.id from the site, base64url */
  userHandle: string;
  userName: string;
  userDisplayName: string;
  /** PKCS#8 ES256 private key, base64url — only ever inside an encrypted item */
  privateKey: string;
  alg: typeof ES256;
  created_at: number;
}

export interface CreateInput {
  /** decided by the caller from the tab URL, never by the page */
  origin: string;
  rpId: string;
  /** base64url, from the page's options */
  challenge: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  /** COSE algorithms the site accepts (pubKeyCredParams); must include -7 */
  algs: number[];
}

export interface CreatedPasskey {
  stored: StoredPasskey;
  /** what navigator.credentials.create resolves to (as JSON, base64url fields) */
  response: {
    id: string;
    rawId: string;
    type: "public-key";
    response: { clientDataJSON: string; attestationObject: string; authenticatorData: string; publicKey: string; publicKeyAlgorithm: number; transports: string[] };
    authenticatorAttachment: "platform";
    clientExtensionResults: Record<string, never>;
  };
}

export async function createPasskey(i: CreateInput): Promise<CreatedPasskey> {
  if (!i.algs.includes(ES256)) throw new Error("the site does not accept ES256");
  const kp = (await subtle().generateKey(EC, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await subtle().exportKey("jwk", kp.publicKey);
  const spki = new Uint8Array(await subtle().exportKey("spki", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle().exportKey("pkcs8", kp.privateKey));
  const credId = randomBytes(32);
  const cose = cborEncode(new Map<Cbor, Cbor>([[1, 2], [3, ES256], [-1, 1], [-2, fromB64url(jwk.x!)], [-3, fromB64url(jwk.y!)]]));
  const authData = concat(
    await sha256(utf8(i.rpId)),
    Uint8Array.of(BASE_FLAGS | FLAGS.AT),
    u32(0),
    AAGUID,
    Uint8Array.of(credId.length >> 8, credId.length & 0xff),
    credId,
    cose,
  );
  const cdj = clientDataJson({ type: "webauthn.create", challenge: i.challenge, origin: i.origin, crossOrigin: false });
  const att = cborEncode({ fmt: "none", attStmt: new Map(), authData });
  const id = toB64url(credId);
  return {
    stored: {
      credentialId: id, rpId: i.rpId, userHandle: i.userHandle, userName: i.userName, userDisplayName: i.userDisplayName,
      privateKey: toB64url(pkcs8), alg: ES256, created_at: Date.now(),
    },
    response: {
      id, rawId: id, type: "public-key",
      response: {
        clientDataJSON: toB64url(cdj), attestationObject: toB64url(att), authenticatorData: toB64url(authData),
        publicKey: toB64url(spki), publicKeyAlgorithm: ES256, transports: ["internal", "hybrid"],
      },
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
    },
  };
}

export interface AssertionInput {
  origin: string;
  rpId: string;
  challenge: string;
}

export interface Assertion {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string };
  authenticatorAttachment: "platform";
  clientExtensionResults: Record<string, never>;
}

/** Signs a login. Refuses when the stored passkey belongs to another rpId. */
export async function getAssertion(p: StoredPasskey, i: AssertionInput): Promise<Assertion> {
  if (p.rpId !== i.rpId) throw new Error("this passkey belongs to another site");
  const authData = concat(await sha256(utf8(i.rpId)), Uint8Array.of(BASE_FLAGS), u32(0));
  const cdj = clientDataJson({ type: "webauthn.get", challenge: i.challenge, origin: i.origin, crossOrigin: false });
  const key = await subtle().importKey("pkcs8", fromB64url(p.privateKey), EC, false, ["sign"]);
  const sig = new Uint8Array(await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, key, concat(authData, await sha256(cdj))));
  return {
    id: p.credentialId, rawId: p.credentialId, type: "public-key",
    response: { clientDataJSON: toB64url(cdj), authenticatorData: toB64url(authData), signature: toB64url(rawToDer(sig)), userHandle: p.userHandle },
    authenticatorAttachment: "platform",
    clientExtensionResults: {},
  };
}

// ---------- which rpId a page may use ----------

/**
 * WebAuthn's rule, applied to the origin the extension read from the tab: the
 * rpId must be the origin's host or a parent domain of it that is not a public
 * suffix (`registrable` is the host's registrable domain, from the caller's
 * public-suffix handling). Only https origins, plus http://localhost for
 * development. Returns the rpId to use, or null to refuse.
 */
export function allowedRpId(origin: string, requested: string | undefined, registrable: string | null): string | null {
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  const local = u.protocol === "http:" && host === "localhost";
  if (u.protocol !== "https:" && !local) return null;
  if (/^\[|^\d+\.\d+\.\d+\.\d+$/.test(host)) return null; // IP addresses cannot be rpIds
  const rp = (requested ?? host).toLowerCase().replace(/\.$/, "");
  if (rp === host) return rp;
  if (!host.endsWith(`.${rp}`)) return null;
  // a parent domain is allowed only down to the registrable domain (never a public suffix)
  if (!registrable || !(rp === registrable || rp.endsWith(`.${registrable}`))) return null;
  return rp;
}
