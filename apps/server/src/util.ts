// Server-side helpers. WebCrypto only; the server never sees a key that can decrypt.
import { type Bytes, concat, fromB64url, toHex, utf8 } from "@cap/core/encoding";

export async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as Bytes));
}

export const sha256Hex = async (data: Uint8Array) => toHex(await sha256(data));

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", key as Bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data as Bytes));
}

/** SHA-256(AK ∥ pepper) as hex. */
export const authHash = (ak: Uint8Array, pepper: Uint8Array) => sha256Hex(concat(ak, pepper));

/** The peppers of a server (src/config.ts): version → value, and the newest version. */
export interface Peppers {
  peppers: ReadonlyMap<number, Uint8Array>;
  pepperVer: number;
}

/** auth_hash of a key (AK or RAK) with the newest pepper: what is stored, with pepper_ver = cfg.pepperVer. */
export const currentAuthHash = (cfg: Peppers, key: Uint8Array) => authHash(key, cfg.peppers.get(cfg.pepperVer)!);

/**
 * Whether a key matches a stored hash made with pepper version `ver`. A hash is computed on every path
 * (unknown email, a version this server no longer has) so the time taken does not tell them apart;
 * a version the server does not have never matches.
 */
export async function matchesAuth(cfg: Peppers, key: Uint8Array, stored: string | null | undefined, ver: number | null | undefined): Promise<boolean> {
  const pepper = cfg.peppers.get(ver ?? 1);
  const given = await authHash(key, pepper ?? cfg.peppers.get(cfg.pepperVer)!);
  return constantTimeEqual(given, stored ?? "0".repeat(64)) && !!pepper && !!stored;
}

/** Constant-time comparison of two equal-length hex strings. */
export function constantTimeEqual(a: string, b: string): boolean {
  const x = utf8(a);
  const y = utf8(b);
  if (x.length !== y.length) return false;
  const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual?: (a: Uint8Array, b: Uint8Array) => boolean };
  if (typeof subtle.timingSafeEqual === "function") return subtle.timingSafeEqual(x, y);
  // Outside Workers (plain Node unit tests): the same constant-time check by hand, no early exit.
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

export function normEmail(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const e = v.trim().toLowerCase();
  // Same rule as /^[^\s@]+@[^\s@]+\.[^\s@]+$/ without the overlapping quantifiers (ASVS V1.3.12, ReDoS):
  // one @ with something before it, no white space, and a dot in the domain that is neither first nor last.
  if (e.length > 254 || /\s/.test(e)) return null;
  const at = e.indexOf("@");
  if (at < 1 || e.indexOf("@", at + 1) >= 0) return null;
  return e.slice(at + 2, -1).includes(".") ? e : null;
}

/** base64url string that decodes to exactly `n` bytes. */
export function b64Bytes(v: unknown, n: number): Bytes | null {
  if (typeof v !== "string" || v.length > 4 * n) return null;
  try {
    const b = fromB64url(v);
    return b.length === n ? b : null;
  } catch {
    return null;
  }
}

/** Looks like a CAP SECURITY ciphertext: base64url, version 1, at least nonce + tag. */
export function isBlob(v: unknown, maxBytes: number): v is string {
  if (typeof v !== "string" || v.length > Math.ceil((maxBytes * 4) / 3) + 4) return false;
  try {
    const b = fromB64url(v);
    return b.length >= 1 + 12 + 16 && b[0] === 1;
  } catch {
    return false;
  }
}

export function randomToken(): Bytes {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return b;
}

/** Uniform integer in [0, n) without bias: a masked draw, drawn again when it lands at or past n (n ≤ 2^31). */
export function randomBelow(n: number): number {
  if (!Number.isInteger(n) || n <= 0 || n > 2 ** 31) throw new Error("bad range");
  let mask = 1;
  while (mask < n) mask *= 2;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    const x = buf[0]! & (mask - 1);
    if (x < n) return x;
  }
}
