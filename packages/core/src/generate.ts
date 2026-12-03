// Password generator and recovery codes. Randomness: crypto.getRandomValues.
import { LABEL, hkdf, unwrap, wrap } from "./crypto.ts";
import { b32decode, b32encode } from "./base32.ts";
import { type Bytes, randomBytes } from "./encoding.ts";

/** Uniform integer in [0, n) by rejection sampling (no modulo bias). */
export function randomInt(n: number): number {
  if (!Number.isInteger(n) || n <= 0 || n > 2 ** 32) throw new Error("bad range");
  const limit = 2 ** 32 - (2 ** 32 % n);
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0]! < limit) return buf[0]! % n;
  }
}

/** Look-alike characters (l 1 I O 0) are left out. */
export const CHARSETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!#$%&*+-=?@^_~",
} as const;

export interface GenerateOptions {
  length?: number;
  lower?: boolean;
  upper?: boolean;
  digits?: boolean;
  symbols?: boolean;
}

/**
 * Random password. Every enabled class appears at least once; candidates that
 * miss a class are redrawn whole, so the result is uniform over valid passwords.
 */
export function generatePassword(opts: GenerateOptions = {}): string {
  const length = opts.length ?? 20;
  const sets = (Object.keys(CHARSETS) as (keyof typeof CHARSETS)[])
    .filter((k) => opts[k] ?? true)
    .map((k) => CHARSETS[k]);
  if (sets.length === 0) throw new Error("no character classes selected");
  if (!Number.isInteger(length) || length < sets.length || length > 256) throw new Error("bad length");
  const alphabet = sets.join("");
  for (;;) {
    let pw = "";
    for (let i = 0; i < length; i++) pw += alphabet[randomInt(alphabet.length)];
    if (sets.every((s) => [...pw].some((c) => s.includes(c)))) return pw;
  }
}

// Recovery code: 256 random bits, RFC 4648 base32 without padding, groups of 4.
export interface RecoveryCode {
  /** Human-readable form, shown to the user once. */
  code: string;
  bytes: Bytes;
}

export function newRecoveryCode(): RecoveryCode {
  const bytes = randomBytes(32);
  return { code: b32encode(bytes).match(/.{1,4}/g)!.join("-"), bytes };
}

export function parseRecoveryCode(code: string): Bytes {
  const bytes = b32decode(code.toUpperCase().replace(/[\s-]/g, ""));
  if (!bytes || bytes.length !== 32) throw new Error("invalid recovery code");
  return bytes;
}

/** Recovery code → RK (HKDF), RK wraps the same VK with the account's VK AAD. */
export async function wrapVaultKeyForRecovery(code: string, vk: Uint8Array, accountId: string) {
  return wrap(await hkdf(parseRecoveryCode(code), LABEL.recovery), vk, LABEL.vkAad(accountId));
}

export async function unwrapVaultKeyWithRecovery(code: string, wrapped: string, accountId: string) {
  return unwrap(await hkdf(parseRecoveryCode(code), LABEL.recovery), wrapped, LABEL.vkAad(accountId));
}

/**
 * Recovery code → RAK (HKDF "cap/v1/recovery-auth"). Proves possession of the
 * code to the server, which stores SHA-256(RAK ∥ pepper). RAK cannot unwrap VK.
 */
export async function deriveRecoveryAuthKey(code: string) {
  return hkdf(parseRecoveryCode(code), LABEL.recoveryAuth);
}
