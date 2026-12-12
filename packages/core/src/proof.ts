// Sessions bound to the device (監査 T-59).
//
// At sign-in the client makes an ECDSA P-256 key pair whose private half cannot be read out
// (extractable: false) and sends the public half (a JWK) as `session_key`. The server keeps it with the
// session. From then on every request of that session carries
//
//   x-cap-proof: <unix ms>.<base64url P1363 signature>
//
// over proofMessage(): the method, the path with its query, the time and the SHA-256 of the body. The
// server accepts a time at most PROOF_SKEW_MS away from its own clock. A token copied to another device is
// useless there: that device cannot sign.

import { fromB64url, toB64url, utf8, type Bytes } from "./encoding.ts";

export const PROOF_HEADER = "x-cap-proof";
/** How far the time in a proof may be from the server's clock, either way. */
export const PROOF_SKEW_MS = 60 * 1000;

const ALG = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

/** The public key as sent and kept: only these four members, in this order. */
export type SessionJwk = { kty: "EC"; crv: "P-256"; x: string; y: string };

const COORD = /^[A-Za-z0-9_-]{43}$/;

/** A well-formed P-256 public JWK, reduced to its four members; null otherwise. */
export function parseSessionJwk(v: unknown): SessionJwk | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const k = v as Record<string, unknown>;
  if (k.kty !== "EC" || k.crv !== "P-256" || typeof k.x !== "string" || typeof k.y !== "string") return null;
  if (!COORD.test(k.x) || !COORD.test(k.y) || "d" in k) return null;
  return { kty: "EC", crv: "P-256", x: k.x, y: k.y };
}

/** A new key pair for one session. The private key never leaves the device (extractable: false). */
export async function newSessionKey(): Promise<{ keys: CryptoKeyPair; jwk: SessionJwk }> {
  const keys = (await crypto.subtle.generateKey(ALG, false, ["sign", "verify"])) as CryptoKeyPair;
  const j = (await crypto.subtle.exportKey("jwk", keys.publicKey)) as JsonWebKey;
  return { keys, jwk: { kty: "EC", crv: "P-256", x: j.x!, y: j.y! } };
}

/**
 * A key pair for a session kept by a process that cannot hold a CryptoKey across runs (the command line and
 * the local MCP keep it in the OS credential store, audit T-59). The private half is exportable only here,
 * at creation; sessionKeyToStore() turns it into text for the store and sessionKeyFromStore() brings it back
 * as a key that cannot be read out again.
 */
export async function newStorableSessionKey(): Promise<{ keys: CryptoKeyPair; jwk: SessionJwk }> {
  const keys = (await crypto.subtle.generateKey(ALG, true, ["sign", "verify"])) as CryptoKeyPair;
  const j = (await crypto.subtle.exportKey("jwk", keys.publicKey)) as JsonWebKey;
  return { keys, jwk: { kty: "EC", crv: "P-256", x: j.x!, y: j.y! } };
}

/** The private JWK of a storable session key, as text for the OS credential store. */
export async function sessionKeyToStore(keys: CryptoKeyPair): Promise<string> {
  const j = (await crypto.subtle.exportKey("jwk", keys.privateKey)) as JsonWebKey;
  if (j.kty !== "EC" || j.crv !== "P-256" || !j.d || !j.x || !j.y) throw new Error("not a P-256 session key");
  return JSON.stringify({ kty: "EC", crv: "P-256", x: j.x, y: j.y, d: j.d });
}

/** The key pair from sessionKeyToStore() text; the private half cannot be exported again. null if malformed. */
export async function sessionKeyFromStore(text: string | null | undefined): Promise<CryptoKeyPair | null> {
  if (!text) return null;
  try {
    const j = JSON.parse(text) as Record<string, unknown>;
    const pub = parseSessionJwk({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });
    if (!pub || typeof j.d !== "string" || !COORD.test(j.d)) return null;
    const privateKey = await crypto.subtle.importKey("jwk", { ...pub, d: j.d, ext: false }, ALG, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey("jwk", { ...pub, ext: true }, ALG, true, ["verify"]);
    return { privateKey, publicKey };
  } catch {
    return null;
  }
}

export async function bodyHash(body: ArrayBuffer | Uint8Array | string | null | undefined): Promise<string> {
  const b = body == null ? new Uint8Array(0) : typeof body === "string" ? utf8(body) : body instanceof Uint8Array ? body : new Uint8Array(body);
  return toB64url(new Uint8Array(await crypto.subtle.digest("SHA-256", b as Bytes)));
}

/** What is signed. `path` is the URL's path and query, as the server sees it. */
export const proofMessage = (method: string, path: string, t: number, hash: string): Bytes =>
  utf8(`cap-proof-v1\n${method.toUpperCase()}\n${path}\n${t}\n${hash}`);

/** The x-cap-proof header value for one request. */
export async function makeProof(key: CryptoKey, method: string, url: string, body: ArrayBuffer | Uint8Array | string | null | undefined, now = Date.now()): Promise<string> {
  const u = new URL(url);
  const sig = await crypto.subtle.sign(SIGN, key, proofMessage(method, u.pathname + u.search, now, await bodyHash(body)));
  return `${now}.${toB64url(new Uint8Array(sig))}`;
}

/** Checks a proof against the kept public key. "ok", or why not. */
export async function checkProof(
  jwk: SessionJwk,
  header: string | undefined,
  method: string,
  path: string,
  body: ArrayBuffer | Uint8Array | null,
  now = Date.now(),
): Promise<"ok" | "missing" | "stale" | "bad"> {
  if (!header) return "missing";
  const m = /^(\d{13})\.([A-Za-z0-9_-]{86})$/.exec(header);
  if (!m) return "bad";
  const t = Number(m[1]);
  if (Math.abs(now - t) > PROOF_SKEW_MS) return "stale";
  try {
    const pub = await crypto.subtle.importKey("jwk", { ...jwk, ext: true }, ALG, false, ["verify"]);
    const ok = await crypto.subtle.verify(SIGN, pub, fromB64url(m[2]!), proofMessage(method, path, t, await bodyHash(body)));
    return ok ? "ok" : "bad";
  } catch {
    return "bad";
  }
}
