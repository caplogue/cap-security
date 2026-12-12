// X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) for
// the v2 seals of docs/PQ_SHARING.md §2. A thin, length-checked wrapper over
// @noble/post-quantum (exact version pinned in package.json; its
// `ml_kem768_x25519` export IS X-Wing — test/xwing.test.ts checks it against the
// draft's test vectors and against @hpke/hybridkem-x-wing, an independent
// implementation). If WebCrypto ML-KEM ships in every runtime we use, only this
// file changes.
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { type Bytes, randomBytes } from "./encoding.ts";

/** X-Wing sizes in bytes (fixed by the draft; one parameter set, no options). */
export const XWING = {
  /** private key = the 32-byte seed; the expanded keys are derived on use */
  seed: 32,
  /** ML-KEM-768 encapsulation key (1184) ∥ X25519 public key (32) */
  publicKey: 1216,
  /** ML-KEM-768 ciphertext (1088) ∥ X25519 ephemeral public key (32) */
  cipherText: 1120,
  sharedSecret: 32,
  /** randomness for one encapsulation (32 for ML-KEM ∥ 32 for the X25519 ephemeral key) */
  encapsSeed: 64,
} as const;

const check = (b: Uint8Array, n: number, what: string) => {
  if (!(b instanceof Uint8Array) || b.length !== n) throw new Error(`${what} must be ${n} bytes`);
};
const own = (b: Uint8Array): Bytes => new Uint8Array(b) as Bytes;

export interface XWingKeyPair {
  /** 32-byte private seed; wrap it before it leaves memory */
  seed: Bytes;
  /** 1,216-byte public key */
  publicKey: Bytes;
}

/** A new key pair, or the one a given 32-byte seed determines. */
export function xwingKeyPair(seed: Uint8Array = randomBytes(XWING.seed)): XWingKeyPair {
  check(seed, XWING.seed, "X-Wing seed");
  const { publicKey, secretKey } = ml_kem768_x25519.keygen(seed);
  return { seed: own(secretKey), publicKey: own(publicKey) };
}

/** The public key that belongs to a seed (for the device's own-key check at unlock). */
export function xwingPublicKey(seed: Uint8Array): Bytes {
  check(seed, XWING.seed, "X-Wing seed");
  return own(ml_kem768_x25519.getPublicKey(seed));
}

/**
 * Encapsulates to a public key: a fresh 32-byte shared secret and the 1,120-byte
 * ciphertext that only the holder of the seed can turn back into it.
 * `eseed` is for test vectors only; leave it out.
 */
export function xwingEncapsulate(publicKey: Uint8Array, eseed?: Uint8Array): { cipherText: Bytes; sharedSecret: Bytes } {
  check(publicKey, XWING.publicKey, "X-Wing public key");
  if (eseed !== undefined) check(eseed, XWING.encapsSeed, "X-Wing encapsulation seed");
  const r = ml_kem768_x25519.encapsulate(publicKey, eseed ?? randomBytes(XWING.encapsSeed));
  return { cipherText: own(r.cipherText), sharedSecret: own(r.sharedSecret) };
}

/**
 * The shared secret from a ciphertext and the recipient's seed. Like every
 * ML-KEM, a wrong or tampered ciphertext yields a different (pseudo-random)
 * secret rather than an error; the AES-GCM unwrap that follows is what fails.
 */
export function xwingDecapsulate(cipherText: Uint8Array, seed: Uint8Array): Bytes {
  check(cipherText, XWING.cipherText, "X-Wing ciphertext");
  check(seed, XWING.seed, "X-Wing seed");
  return own(ml_kem768_x25519.decapsulate(cipherText, seed));
}
