// Account key pairs (X25519) and vault keys sealed to them. docs/DESIGN.md §2.
// WebCrypto only: X25519 ECDH → HKDF → AES-GCM (the same wrap() as everywhere).
import { hkdf, unwrap, wrap } from "./crypto.ts";
import { type Bytes, concat, fromB64url, toB64url, utf8 } from "./encoding.ts";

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
