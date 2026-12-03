// Prelogin answers that do not reveal whether an account exists.
//
// The problem: prelogin must return the real salt and KDF parameters of an
// account (the client needs them to derive MK), and accounts may raise their
// parameters above the default. If unknown emails always got DEFAULT_KDF, any
// response with raised parameters would prove the account exists.
//
// The approach (see docs/THREAT_MODEL.md, "Account enumerator"):
//
//   1. Real accounts can only hold parameters from a finite, public ladder
//      (KDF_LADDER in packages/core/src/params.ts; enforced on register and
//      on password change in index.ts).
//   2. For an unknown email the server derives r = HMAC-SHA-256(PEPPER,
//      "prelogin|" ∥ email) and uses it as a deterministic random source:
//        - salt   = r[0..16)                        (unchanged from v0.1)
//        - kdf    = DEFAULT_KDF with probability 1 - FAKE_RAISED_PER_256/256,
//                   otherwise one ladder rung per axis from r[16..20)
//      Every value a real account can hold is reachable by the fake
//      generator, so no single response is proof of existence, and the same
//      email always gets the same answer (no "ask twice and compare").
//   3. Both branches build the response through the same function, so the
//      JSON shape, key order and types are identical, and the HMAC is
//      computed on every request so the work done does not depend on whether
//      the account exists.
//
// What this does not hide (documented as residual risk): a statistical prior
// (if almost no real users raise parameters, raised answers are more likely to
// be fake, not less), and a change of salt over time when a real user changes
// the master password.
import { toB64url, utf8 } from "@cap/core/encoding";
import { DEFAULT_KDF, KDF_LADDER, type KdfParams, SALT_BYTES } from "@cap/core/params";
import { hmacSha256 } from "./util.ts";

/** Out of 256: how many unknown emails are answered as using a device key (v0.22, about 8 %). */
export const FAKE_DK_PER_256 = 20;

/** Out of 256: how many unknown emails are answered with raised parameters (≈15 %). */
export const FAKE_RAISED_PER_256 = 38;

/**
 * Index into a ladder of length n: the number of leading 1-bits of `byte`,
 * capped at n - 1. P(i) = 2^-(i+1), so cheaper rungs are more likely and every
 * rung is reachable.
 */
export function ladderIndex(byte: number, n: number): number {
  let i = 0;
  while (i < n - 1 && i < 8 && (byte & (0x80 >> i)) !== 0) i++;
  return i;
}

/** Deterministic fake KDF parameters from 4 pseudo-random bytes. */
export function fakeKdf(r: Uint8Array): KdfParams {
  if (r[0]! >= FAKE_RAISED_PER_256) return { m: DEFAULT_KDF.m, t: DEFAULT_KDF.t, p: DEFAULT_KDF.p };
  return {
    m: KDF_LADDER.m[ladderIndex(r[1]!, KDF_LADDER.m.length)]!,
    t: KDF_LADDER.t[ladderIndex(r[2]!, KDF_LADDER.t.length)]!,
    p: KDF_LADDER.p[ladderIndex(r[3]!, KDF_LADDER.p.length)]!,
  };
}

export interface PreloginAnswer {
  salt: string;
  kdf: { m: number; t: number; p: number };
  /** the account mixes a device key into the master key (v0.22) */
  device_key: boolean;
}

/** The single place that shapes a prelogin response (same keys, order and types for both branches). */
export const preloginAnswer = (salt: string, k: KdfParams, deviceKey = false): PreloginAnswer => ({
  salt,
  kdf: { m: Number(k.m), t: Number(k.t), p: Number(k.p) },
  device_key: deviceKey === true,
});

/** The answer an unknown email gets. Stable for a given pepper and email. */
export async function fakePrelogin(pepper: Uint8Array, email: string): Promise<PreloginAnswer> {
  const r = await hmacSha256(pepper, utf8(`prelogin|${email}`));
  return preloginAnswer(toB64url(r.subarray(0, SALT_BYTES)), fakeKdf(r.subarray(SALT_BYTES, SALT_BYTES + 4)), r[SALT_BYTES + 4]! < FAKE_DK_PER_256);
}
