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

/** Constant-time comparison of two equal-length hex strings. */
export function constantTimeEqual(a: string, b: string): boolean {
  const x = utf8(a);
  const y = utf8(b);
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

export function normEmail(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const e = v.trim().toLowerCase();
  return e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) ? e : null;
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
