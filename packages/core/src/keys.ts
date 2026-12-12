// Account key pairs (X25519) and vault keys sealed to them. docs/DESIGN.md §2.
// WebCrypto only: X25519 ECDH → HKDF → AES-GCM (the same wrap() as everywhere).
import { hkdf, unwrap, wrap } from "./crypto.ts";
import { type Bytes, concat, fromB64url, toB64url, utf8 } from "./encoding.ts";
import { XWING, xwingDecapsulate, xwingEncapsulate, xwingPublicKey } from "./xwing.ts";

const subtle = () => globalThis.crypto.subtle;
const X25519 = { name: "X25519" } as const;
const PUB_BYTES = 32;

/** HKDF label and AAD strings for the vault layer. Changing any of these breaks existing vaults. */
export const VAULT_LABEL = {
  seal: "cap/v1/seal",
  /** the account's X25519 private key (PKCS#8), wrapped by the personal vault key */
  skAad: (accountId: string) => `cap/v1/sk|${accountId}`,
  /** a vault key sealed to one member: binds vault and recipient */
  vaultKeyAad: (vaultId: string, accountId: string) => `cap/v1/vault-key|${vaultId}|${accountId}`,
  /** a grantor's VK sealed to a trusted contact for emergency access: binds both accounts */
  emergencyAad: (grantorId: string, granteeId: string) => `cap/v1/emergency-vk|${grantorId}|${granteeId}`,
} as const;

export interface AccountKeyPair {
  /** raw X25519 public key, 32 bytes */
  publicKey: Bytes;
  /** PKCS#8 private key; wrap it before it leaves memory */
  privateKey: Bytes;
}

export async function generateAccountKeyPair(): Promise<AccountKeyPair> {
  const kp = (await subtle().generateKey(X25519, true, ["deriveBits"])) as CryptoKeyPair;
  return {
    publicKey: new Uint8Array(await subtle().exportKey("raw", kp.publicKey)),
    privateKey: new Uint8Array(await subtle().exportKey("pkcs8", kp.privateKey)),
  };
}

const importPublic = (raw: Uint8Array) => {
  if (raw.length !== PUB_BYTES) throw new Error("public key must be 32 bytes");
  return subtle().importKey("raw", raw as Bytes, X25519, true, []);
};
const importPrivate = (pkcs8: Uint8Array) => subtle().importKey("pkcs8", pkcs8 as Bytes, X25519, true, ["deriveBits"]);

/** The public key that belongs to a PKCS#8 private key (from its JWK "x"). */
export async function publicKeyOf(privateKey: Uint8Array): Promise<Bytes> {
  const jwk = await subtle().exportKey("jwk", await importPrivate(privateKey));
  if (!jwk.x) throw new Error("not an X25519 private key");
  return fromB64url(jwk.x);
}

async function sharedKey(priv: CryptoKey, pub: CryptoKey, epk: Uint8Array, rpk: Uint8Array): Promise<Bytes> {
  const shared = new Uint8Array(await subtle().deriveBits({ name: "X25519", public: pub }, priv, 256));
  // A low-order public key gives an all-zero secret: refuse it.
  if (shared.every((b) => b === 0)) throw new Error("invalid public key");
  const key = await hkdf(concat(shared, epk, rpk), VAULT_LABEL.seal);
  shared.fill(0);
  return key;
}

/**
 * Seals a 32-byte key to a recipient's X25519 public key (ephemeral-static
 * ECDH). Output: base64url(ephemeral public key) "." wrap(...).
 */
export async function sealKey(recipientPublicKey: Uint8Array, key: Uint8Array, aad: string): Promise<string> {
  const rpk = await importPublic(recipientPublicKey);
  const eph = (await subtle().generateKey(X25519, true, ["deriveBits"])) as CryptoKeyPair;
  const epk = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
  const k = await sharedKey(eph.privateKey, rpk, epk, recipientPublicKey);
  try {
    return `${toB64url(epk)}.${await wrap(k, key, aad)}`;
  } finally {
    k.fill(0);
  }
}

/** Inverse of sealKey, with the recipient's PKCS#8 private key. Throws on any mismatch. */
export async function openSealedKey(privateKey: Uint8Array, sealed: string, aad: string): Promise<Bytes> {
  const dot = sealed.indexOf(".");
  if (dot < 0) throw new Error("decryption failed");
  const epk = fromB64url(sealed.slice(0, dot));
  const priv = await importPrivate(privateKey);
  const rpk = await publicKeyOf(privateKey);
  const k = await sharedKey(priv, await importPublic(epk), epk, rpk);
  try {
    return await unwrap(k, sealed.slice(dot + 1), aad);
  } finally {
    k.fill(0);
  }
}

/** The account's private key is wrapped by its personal vault key (= the VK). */
export const wrapPrivateKey = (vk: Uint8Array, privateKey: Uint8Array, accountId: string) =>
  wrap(vk, privateKey, VAULT_LABEL.skAad(accountId));
export const unwrapPrivateKey = (vk: Uint8Array, wrapped: string, accountId: string) =>
  unwrap(vk, wrapped, VAULT_LABEL.skAad(accountId));

export const sealVaultKey = (recipientPublicKey: Uint8Array, vaultKey: Uint8Array, vaultId: string, recipientId: string) =>
  sealKey(recipientPublicKey, vaultKey, VAULT_LABEL.vaultKeyAad(vaultId, recipientId));
export const openVaultKey = (privateKey: Uint8Array, sealed: string, vaultId: string, accountId: string) =>
  openSealedKey(privateKey, sealed, VAULT_LABEL.vaultKeyAad(vaultId, accountId));

/** Emergency access: the grantor's VK sealed to the grantee's public key. */
export const sealEmergencyKey = (granteePublicKey: Uint8Array, vk: Uint8Array, grantorId: string, granteeId: string) =>
  sealKey(granteePublicKey, vk, VAULT_LABEL.emergencyAad(grantorId, granteeId));
export const openEmergencyKey = (privateKey: Uint8Array, sealed: string, grantorId: string, granteeId: string) =>
  openSealedKey(privateKey, sealed, VAULT_LABEL.emergencyAad(grantorId, granteeId));

/**
 * A contact code is what a trusted contact hands the grantor out of band:
 * "<account id>.<public key>". The grantor seals to the key in the code, not to
 * one the server returns, so the server cannot slip in a key of its own.
 */
export const contactCode = (accountId: string, publicKey: Uint8Array) => `${accountId}.${toB64url(publicKey)}`;
export function parseContactCode(code: string): { accountId: string; publicKey: Bytes } {
  const m = /^([A-Za-z0-9_-]{16,64})\.([A-Za-z0-9_-]{43})$/.exec(code.trim());
  if (!m) throw new Error("invalid contact code");
  return { accountId: m[1]!, publicKey: fromB64url(m[2]!) };
}

/**
 * A key's fingerprint for comparing out of band (in person, by phone): six
 * groups of five digits from SHA-256("cap/v1/fingerprint|" ∥ public key).
 * Both people open their own screen and read it aloud; a server that swapped
 * the key would show a different number on one side.
 */
export async function keyFingerprint(publicKey: Uint8Array): Promise<string> {
  if (publicKey.length !== PUB_BYTES) throw new Error("public key must be 32 bytes");
  const d = new Uint8Array(await subtle().digest("SHA-256", concat(utf8("cap/v1/fingerprint|"), publicKey) as Bytes));
  const groups: string[] = [];
  for (let g = 0; g < 6; g++) {
    let n = 0;
    for (let i = 0; i < 5; i++) n = n * 256 + d[g * 5 + i]!;
    groups.push(String(n % 100000).padStart(5, "0"));
  }
  return groups.join(" ");
}

// ---------------------------------------------------------------------------
// v2: X-Wing (ML-KEM-768 + X25519) seals, contact codes and fingerprints.
// docs/PQ_SHARING.md §2. Everything v1 above stays as it is and stays readable.
// ---------------------------------------------------------------------------

/** HKDF labels and AAD strings for v2. Every one differs from its v1 twin, so a
 * v2 wrap can never be opened as a v1 wrap and the reverse. Changing any of these
 * breaks existing v2 seals. */
export const VAULT_LABEL_V2 = {
  seal: "cap/v2/seal",
  /** the account's X-Wing seed (32 bytes), wrapped by the personal vault key */
  skAad: (accountId: string) => `cap/v2/sk|${accountId}`,
  vaultKeyAad: (vaultId: string, accountId: string) => `cap/v2/vault-key|${vaultId}|${accountId}`,
  emergencyAad: (grantorId: string, granteeId: string) => `cap/v2/emergency-vk|${grantorId}|${granteeId}`,
  contact: "cap/v2/contact|",
  fingerprint: "cap/v2/fingerprint|",
  /** §3.4: HKDF label of the emergency-access upgrade tag, and the start of the message it MACs */
  upgrade: "cap/v2/upgrade",
  upgradeMsg: (granteeId: string, grantorId: string) => `cap/v2/upgrade|${granteeId}|${grantorId}|`,
  /** the grantee's v1 key the grantor sealed to, kept by the grantor under its own VK (the server cannot swap it) */
  emergencyPinAad: (grantorId: string, granteeId: string) => `cap/v2/emergency-pin|${grantorId}|${granteeId}`,
} as const;

/** A v2 seal starts with this. A v1 seal starts with a 43-char base64url key (no ".") so it can never start with "x2.". */
export const SEAL_V2_PREFIX = "x2.";
const CT_B64 = Math.ceil((XWING.cipherText * 4) / 3); // 1,494

const sha256 = async (...parts: Uint8Array[]): Promise<Bytes> =>
  new Uint8Array(await subtle().digest("SHA-256", concat(...parts) as Bytes));

async function sealKeyV2Raw(recipientPublicKey: Uint8Array, ss: Uint8Array): Promise<Bytes> {
  // SK = HKDF(ss ∥ SHA-256(pk_recipient), "cap/v2/seal"): binds the recipient's whole hybrid key.
  return hkdf(concat(ss, await sha256(recipientPublicKey)), VAULT_LABEL_V2.seal);
}

/** Which version a sealed key string is (1 = X25519, 2 = X-Wing). Throws on neither shape. */
export function sealVersion(sealed: string): 1 | 2 {
  if (sealed.startsWith(SEAL_V2_PREFIX)) return 2;
  if (/^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]+$/.test(sealed)) return 1;
  throw new Error("invalid sealed key");
}

/**
 * Seals a 32-byte key to a recipient's X-Wing public key (1,216 bytes).
 * Output: "x2." base64url(X-Wing ciphertext) "." wrap(SK, key, aad).
 */
export async function sealKeyV2(recipientPublicKey: Uint8Array, key: Uint8Array, aad: string): Promise<string> {
  const { cipherText, sharedSecret } = xwingEncapsulate(recipientPublicKey);
  const k = await sealKeyV2Raw(recipientPublicKey, sharedSecret);
  sharedSecret.fill(0);
  try {
    return `${SEAL_V2_PREFIX}${toB64url(cipherText)}.${await wrap(k, key, aad)}`;
  } finally {
    k.fill(0);
  }
}

/** Inverse of sealKeyV2, with the recipient's 32-byte X-Wing seed. Refuses v1 seals and throws on any mismatch. */
export async function openSealedKeyV2(seed: Uint8Array, sealed: string, aad: string): Promise<Bytes> {
  if (!sealed.startsWith(SEAL_V2_PREFIX)) throw new Error("decryption failed");
  const body = sealed.slice(SEAL_V2_PREFIX.length);
  const dot = body.indexOf(".");
  if (dot !== CT_B64) throw new Error("decryption failed");
  const ct = fromB64url(body.slice(0, dot));
  const ss = xwingDecapsulate(ct, seed);
  const k = await sealKeyV2Raw(xwingPublicKey(seed), ss);
  ss.fill(0);
  try {
    return await unwrap(k, body.slice(dot + 1), aad);
  } finally {
    k.fill(0);
  }
}

/** The account's X-Wing seed is wrapped by its personal vault key (= the VK), like the v1 private key. */
export async function wrapPrivateKeyV2(vk: Uint8Array, seed: Uint8Array, accountId: string): Promise<string> {
  if (seed.length !== XWING.seed) throw new Error("X-Wing seed must be 32 bytes");
  return wrap(vk, seed, VAULT_LABEL_V2.skAad(accountId));
}
export async function unwrapPrivateKeyV2(vk: Uint8Array, wrapped: string, accountId: string): Promise<Bytes> {
  const seed = await unwrap(vk, wrapped, VAULT_LABEL_V2.skAad(accountId));
  if (seed.length !== XWING.seed) throw new Error("decryption failed");
  return seed;
}

export const sealVaultKeyV2 = (recipientPublicKey: Uint8Array, vaultKey: Uint8Array, vaultId: string, recipientId: string) =>
  sealKeyV2(recipientPublicKey, vaultKey, VAULT_LABEL_V2.vaultKeyAad(vaultId, recipientId));
export const openVaultKeyV2 = (seed: Uint8Array, sealed: string, vaultId: string, accountId: string) =>
  openSealedKeyV2(seed, sealed, VAULT_LABEL_V2.vaultKeyAad(vaultId, accountId));
export const sealEmergencyKeyV2 = (granteePublicKey: Uint8Array, vk: Uint8Array, grantorId: string, granteeId: string) =>
  sealKeyV2(granteePublicKey, vk, VAULT_LABEL_V2.emergencyAad(grantorId, granteeId));
export const openEmergencyKeyV2 = (seed: Uint8Array, sealed: string, grantorId: string, granteeId: string) =>
  openSealedKeyV2(seed, sealed, VAULT_LABEL_V2.emergencyAad(grantorId, granteeId));

/** The account's own keys, whichever versions it has. */
export interface AccountPrivateKeys {
  /** v1 X25519 PKCS#8 */
  privateKey?: Uint8Array;
  /** v2 X-Wing seed */
  seed?: Uint8Array;
}

/** Opens a sealed vault key of either version with the matching own key (the AAD label follows the version). */
export function openVaultKeyAny(keys: AccountPrivateKeys, sealed: string, vaultId: string, accountId: string): Promise<Bytes> {
  if (sealVersion(sealed) === 2) {
    if (!keys.seed) return Promise.reject(new Error("no v2 key on this device"));
    return openVaultKeyV2(keys.seed, sealed, vaultId, accountId);
  }
  if (!keys.privateKey) return Promise.reject(new Error("no v1 key on this device"));
  return openVaultKey(keys.privateKey, sealed, vaultId, accountId);
}
/** Same as openVaultKeyAny, for an emergency-access seal. */
export function openEmergencyKeyAny(keys: AccountPrivateKeys, sealed: string, grantorId: string, granteeId: string): Promise<Bytes> {
  if (sealVersion(sealed) === 2) {
    if (!keys.seed) return Promise.reject(new Error("no v2 key on this device"));
    return openEmergencyKeyV2(keys.seed, sealed, grantorId, granteeId);
  }
  if (!keys.privateKey) return Promise.reject(new Error("no v1 key on this device"));
  return openEmergencyKey(keys.privateKey, sealed, grantorId, granteeId);
}

const checkV2Key = (publicKey: Uint8Array) => {
  if (publicKey.length !== XWING.publicKey) throw new Error(`X-Wing public key must be ${XWING.publicKey} bytes`);
};

/** SHA-256("cap/v2/contact|" ∥ X-Wing public key): what a v2 contact code commits to. */
export async function contactKeyHash(publicKey: Uint8Array): Promise<Bytes> {
  checkV2Key(publicKey);
  return sha256(utf8(VAULT_LABEL_V2.contact), publicKey);
}

/**
 * Contact code v2: "c2.<account id>.<base64url SHA-256 of the key>" (49–110 chars).
 * The X-Wing key is too long to hand over, so the code carries its hash; the
 * device fetches the key from the server and refuses it unless
 * contactKeyMatches() — the server can only answer with the key the code commits to.
 */
export const contactCodeV2 = async (accountId: string, publicKey: Uint8Array) =>
  `c2.${accountId}.${toB64url(await contactKeyHash(publicKey))}`;

export type ParsedContactCode =
  | { version: 1; accountId: string; publicKey: Bytes }
  | { version: 2; accountId: string; keyHash: Bytes };

/** Parses a v1 ("<id>.<key>") or v2 ("c2.<id>.<hash>") contact code. */
export function parseAnyContactCode(code: string): ParsedContactCode {
  const t = code.trim();
  const m = /^c2\.([A-Za-z0-9_-]{16,64})\.([A-Za-z0-9_-]{43})$/.exec(t);
  if (m) return { version: 2, accountId: m[1]!, keyHash: fromB64url(m[2]!) };
  return { version: 1, ...parseContactCode(t) };
}

/** Does a key fetched from the server match the hash in a v2 contact code? (constant time over the 32 bytes) */
export async function contactKeyMatches(keyHash: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  if (keyHash.length !== 32 || publicKey.length !== XWING.publicKey) return false;
  const h = await contactKeyHash(publicKey);
  let d = 0;
  for (let i = 0; i < 32; i++) d |= h[i]! ^ keyHash[i]!;
  return d === 0;
}

/**
 * Fingerprint v2: six groups of five digits from SHA-256("cap/v2/fingerprint|" ∥
 * X-Wing public key), read aloud like v1. The label differs from v1, so a v1 and a
 * v2 fingerprint never look alike for related keys.
 */
export async function keyFingerprintV2(publicKey: Uint8Array): Promise<string> {
  checkV2Key(publicKey);
  const d = await sha256(utf8(VAULT_LABEL_V2.fingerprint), publicKey);
  const groups: string[] = [];
  for (let g = 0; g < 6; g++) {
    let n = 0;
    for (let i = 0; i < 5; i++) n = n * 256 + d[g * 5 + i]!;
    groups.push(String(n % 100000).padStart(5, "0"));
  }
  return groups.join(" ");
}

// ---------------------------------------------------------------------------
// Authenticated key upgrade for emergency access (PQ_SHARING.md §3.4, #1762).
// The grantor and grantee share no key, so the grantee binds its new X-Wing key
// to the v1 key the grantor sealed to with a static-static X25519 MAC:
//   tag = HMAC(HKDF(X25519(sk1_M, pk1_G) ∥ pk1_M ∥ pk1_G, "cap/v2/upgrade"),
//              "cap/v2/upgrade|<M>|<G>|" ∥ SHA-256(pk2_M))
// Only the holders of sk1_M or sk1_G can make it. Authentication only has to
// hold now (classical is enough); what is sealed afterwards is post-quantum.
// ---------------------------------------------------------------------------

async function upgradeKey(ownPrivateKey: Uint8Array, otherPublicKey: Uint8Array, pk1M: Uint8Array, pk1G: Uint8Array): Promise<CryptoKey> {
  const shared = new Uint8Array(await subtle().deriveBits({ name: "X25519", public: await importPublic(otherPublicKey) }, await importPrivate(ownPrivateKey), 256));
  if (shared.every((b) => b === 0)) throw new Error("invalid public key");
  const k = await hkdf(concat(shared, pk1M, pk1G), VAULT_LABEL_V2.upgrade);
  shared.fill(0);
  try {
    return await subtle().importKey("raw", k as Bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  } finally {
    k.fill(0);
  }
}

const upgradeMessage = async (granteeId: string, grantorId: string, pk2M: Uint8Array) => {
  checkV2Key(pk2M);
  return concat(utf8(VAULT_LABEL_V2.upgradeMsg(granteeId, grantorId)), await sha256(pk2M));
};

/** Grantee M: the tag binding its X-Wing key pk2M to its v1 key, for grantor G (whose v1 key is pk1G). */
export async function emergencyUpgradeTag(granteePrivateKey: Uint8Array, granteeId: string, grantorId: string, grantorPublicKey: Uint8Array, pk2M: Uint8Array): Promise<string> {
  const pk1M = await publicKeyOf(granteePrivateKey);
  const key = await upgradeKey(granteePrivateKey, grantorPublicKey, pk1M, grantorPublicKey);
  return toB64url(new Uint8Array(await subtle().sign("HMAC", key, (await upgradeMessage(granteeId, grantorId, pk2M)) as Bytes)));
}

/** Grantor G: checks M's tag against the v1 key G sealed to (pk1M, from G's own pin — never from the server). */
export async function verifyEmergencyUpgradeTag(
  grantorPrivateKey: Uint8Array,
  grantorId: string,
  granteeId: string,
  granteePublicKey: Uint8Array,
  pk2M: Uint8Array,
  tag: string,
): Promise<boolean> {
  let mac: Bytes;
  try {
    mac = fromB64url(tag);
  } catch {
    return false;
  }
  if (mac.length !== 32) return false;
  const pk1G = await publicKeyOf(grantorPrivateKey);
  const key = await upgradeKey(grantorPrivateKey, granteePublicKey, granteePublicKey, pk1G);
  return subtle().verify("HMAC", key, mac as Bytes, (await upgradeMessage(granteeId, grantorId, pk2M)) as Bytes);
}

/** Grantor: keeps the grantee's v1 key (from the contact code) under its own VK, so a later upgrade is checked against it. */
export const wrapEmergencyPin = (vk: Uint8Array, granteePublicKey: Uint8Array, grantorId: string, granteeId: string) =>
  wrap(vk, granteePublicKey, VAULT_LABEL_V2.emergencyPinAad(grantorId, granteeId));
export async function unwrapEmergencyPin(vk: Uint8Array, pin: string, grantorId: string, granteeId: string): Promise<Bytes> {
  const k = await unwrap(vk, pin, VAULT_LABEL_V2.emergencyPinAad(grantorId, granteeId));
  if (k.length !== PUB_BYTES) throw new Error("bad pin");
  return k;
}
