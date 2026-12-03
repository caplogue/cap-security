// TOTP (RFC 6238) for two-step sign-in codes. Free on every plan.
//
// The secret lives only in the encrypted item body (field `totp`, an
// otpauth:// URI or a bare base32 secret, as Bitwarden and other managers
// store it). Codes are computed on the device with WebCrypto HMAC; neither the
// secret nor a code is ever sent to the server.
import { b32decode, b32encode } from "./base32.ts";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpSpec {
  /** base32 secret, upper case, no padding or spaces */
  secret: string;
  algorithm: TotpAlgorithm;
  digits: 6 | 7 | 8;
  /** seconds per code */
  period: number;
  issuer?: string;
  account?: string;
}

/** Base32 (RFC 4648) to bytes. Spaces, dashes and padding are ignored; lower case is accepted. */
export function base32Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s=-]/g, "");
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error("the TOTP secret is not valid base32");
  const out = b32decode(clean)!;
  if (!out.length) throw new Error("the TOTP secret is too short");
  return out;
}

export const base32Encode = (b: Uint8Array): string => b32encode(b);

const ALGS: Record<string, TotpAlgorithm> = { SHA1: "SHA1", SHA256: "SHA256", SHA512: "SHA512", "SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-512": "SHA512" };

/**
 * Reads what an item's `totp` field holds: an otpauth://totp/ URI (from a QR
 * code or another password manager) or a bare base32 secret (defaults: SHA1,
 * 6 digits, 30 s). Steam's "steam://" and HOTP are refused with a message.
 */
export function parseTotp(input: string): TotpSpec {
  const s = input.trim();
  if (!s) throw new Error("empty TOTP secret");
  if (/^otpauth:/i.test(s)) {
    let u: URL;
    try {
      u = new URL(s);
    } catch {
      throw new Error("the otpauth:// link is malformed");
    }
    const kind = u.host.toLowerCase() || u.pathname.replace(/^\/\//, "").split("/")[0]!.toLowerCase();
    if (kind === "hotp") throw new Error("counter-based codes (HOTP) are not supported; only time-based (TOTP)");
    if (kind !== "totp") throw new Error("the link is not an otpauth://totp/ link");
    const p = u.searchParams;
    const secret = p.get("secret") ?? "";
    base32Decode(secret); // validates
    const alg = ALGS[(p.get("algorithm") ?? "SHA1").toUpperCase()];
    if (!alg) throw new Error(`unsupported TOTP algorithm ${p.get("algorithm")}`);
    const digits = Number(p.get("digits") ?? 6);
    if (digits !== 6 && digits !== 7 && digits !== 8) throw new Error("TOTP codes must have 6, 7 or 8 digits");
    const period = Number(p.get("period") ?? 30);
    if (!Number.isInteger(period) || period < 1 || period > 600) throw new Error("the TOTP period must be 1 to 600 seconds");
    const label = decodeURIComponent((u.pathname || "").replace(/^\/+/, "").replace(/^totp\//i, ""));
    const [labelIssuer, account] = label.includes(":") ? [label.slice(0, label.indexOf(":")), label.slice(label.indexOf(":") + 1)] : ["", label];
    const issuer = p.get("issuer") ?? labelIssuer;
    return {
      secret: secret.toUpperCase().replace(/[\s=-]/g, ""),
      algorithm: alg,
      digits,
      period,
      ...(issuer ? { issuer: issuer.trim() } : {}),
      ...(account.trim() ? { account: account.trim() } : {}),
    };
  }
  if (/^steam:/i.test(s)) throw new Error("Steam Guard codes are not supported");
  base32Decode(s);
  return { secret: s.toUpperCase().replace(/[\s=-]/g, ""), algorithm: "SHA1", digits: 6, period: 30 };
}

/** The canonical otpauth:// URI for a spec (what the item stores after it is set in CAP SECURITY). */
export function totpUri(t: TotpSpec): string {
  const label = [t.issuer, t.account].filter(Boolean).map((x) => encodeURIComponent(x!)).join(":") || "CAP%20SECURITY";
  const q = new URLSearchParams({ secret: t.secret });
  if (t.issuer) q.set("issuer", t.issuer);
  if (t.algorithm !== "SHA1") q.set("algorithm", t.algorithm);
  if (t.digits !== 6) q.set("digits", String(t.digits));
  if (t.period !== 30) q.set("period", String(t.period));
  return `otpauth://totp/${label}?${q.toString()}`;
}

const HASH: Record<TotpAlgorithm, string> = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

/** HOTP (RFC 4226) value for a counter. */
export async function hotp(key: Uint8Array, counter: number, digits: number, algorithm: TotpAlgorithm): Promise<string> {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const k = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: HASH[algorithm] }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
  const off = mac[mac.length - 1]! & 0x0f;
  const bin = ((mac[off]! & 0x7f) << 24) | (mac[off + 1]! << 16) | (mac[off + 2]! << 8) | mac[off + 3]!;
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** The current code and how many seconds it stays valid. `now` in milliseconds. */
export async function totpCode(spec: TotpSpec | string, now: number = Date.now()): Promise<{ code: string; remaining: number; period: number }> {
  const t = typeof spec === "string" ? parseTotp(spec) : spec;
  const secs = Math.floor(now / 1000);
  const code = await hotp(base32Decode(t.secret), Math.floor(secs / t.period), t.digits, t.algorithm);
  return { code, remaining: t.period - (secs % t.period), period: t.period };
}

/** Whether an item body holds a usable TOTP secret. */
export function hasTotp(b: object | null | undefined): boolean {
  const t = (b as { totp?: unknown } | null | undefined)?.totp;
  if (typeof t !== "string" || !t.trim()) return false;
  try {
    parseTotp(t);
    return true;
  } catch {
    return false;
  }
}
