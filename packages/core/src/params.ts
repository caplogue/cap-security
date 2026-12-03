// KDF parameters and the downgrade rule. Imported by the server too,
// so this file must not pull in Argon2.

export interface KdfParams {
  /** Argon2id memory in KiB */
  m: number;
  /** iterations */
  t: number;
  /** parallelism */
  p: number;
}

/** Design default: Argon2id m=64 MiB, t=3, p=4. Also the floor. */
export const DEFAULT_KDF: Readonly<KdfParams> = Object.freeze({ m: 65536, t: 3, p: 4 });
export const MIN_KDF: Readonly<KdfParams> = DEFAULT_KDF;
/** Upper sanity bound so a client cannot be tricked into a resource bomb. */
export const MAX_KDF: Readonly<KdfParams> = Object.freeze({ m: 1048576, t: 20, p: 16 });

export const SALT_BYTES = 16;

export function isKdfParams(x: unknown): x is KdfParams {
  if (!x || typeof x !== "object") return false;
  const k = x as Record<string, unknown>;
  return ["m", "t", "p"].every((f) => Number.isSafeInteger(k[f]) && (k[f] as number) > 0);
}

/** Within [MIN_KDF, MAX_KDF] on every axis. */
export function isKdfAcceptable(k: KdfParams): boolean {
  return (
    isKdfParams(k) &&
    k.m >= MIN_KDF.m && k.t >= MIN_KDF.t && k.p >= MIN_KDF.p &&
    k.m <= MAX_KDF.m && k.t <= MAX_KDF.t && k.p <= MAX_KDF.p
  );
}

/** Downgrade protection: no axis of `next` may be lower than `current`. */
export function isKdfDowngrade(current: KdfParams, next: KdfParams): boolean {
  return next.m < current.m || next.t < current.t || next.p < current.p;
}

export function assertKdfUpgradeOnly(current: KdfParams, next: KdfParams): void {
  if (!isKdfAcceptable(next)) throw new Error("KDF parameters out of range");
  if (isKdfDowngrade(current, next)) throw new Error("KDF parameters may only be raised");
}

/**
 * The only KDF values a server accepts when an account is created or its
 * password is changed (each axis independently, all within [MIN_KDF, MAX_KDF]).
 * A finite ladder lets the server answer prelogin for unknown emails with
 * values that real accounts could also have (see apps/server/src/prelogin.ts),
 * so raised parameters do not reveal that an account exists.
 */
export const KDF_LADDER: Readonly<{ m: readonly number[]; t: readonly number[]; p: readonly number[] }> = Object.freeze({
  m: Object.freeze([65536, 131072, 262144, 524288, 1048576]),
  t: Object.freeze([3, 4, 5, 6, 8, 10, 12, 16, 20]),
  p: Object.freeze([4, 8, 16]),
});

export function isKdfOnLadder(k: KdfParams): boolean {
  return isKdfAcceptable(k) && KDF_LADDER.m.includes(k.m) && KDF_LADDER.t.includes(k.t) && KDF_LADDER.p.includes(k.p);
}
