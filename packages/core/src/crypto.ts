// Key hierarchy from docs/DESIGN.md §2. WebCrypto + hash-wasm (Argon2id) only.
import { argon2id } from "hash-wasm";
import { type Bytes, concat, fromB64url, fromUtf8, randomBytes, toB64url, utf8 } from "./encoding.ts";
import { type KdfParams, isKdfAcceptable, SALT_BYTES } from "./params.ts";

const subtle = () => globalThis.crypto.subtle;

export const FORMAT_VERSION = 1;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

/** HKDF labels and AAD strings. Changing any of these breaks every existing vault. */
export const LABEL = {
  auth: "cap/v1/auth",
  kek: "cap/v1/kek",
  prf: "cap/v1/prf",
  /** #3506: the server's half of a device's wrap for "security key PIN not required" */
  pinWrap: "cap/v1/pin-wrap",
  pinWrapAad: (accountId: string, wrapId: string) => `cap/v1/pin-wrap|${accountId}|${wrapId}`,
  recovery: "cap/v1/recovery",
  recoveryAuth: "cap/v1/recovery-auth",
  vkAad: (accountId: string) => `cap/v1/vk|${accountId}`,
  ikAad: (itemId: string) => `cap/v1/ik|${itemId}`,
  itemAad: (itemId: string, revision: number) => `cap/v1/item|${itemId}|${revision}`,
} as const;

export const newSalt = (): Bytes => randomBytes(SALT_BYTES);

/** master password → MK (32 B). Refuses parameters outside the allowed range. */
export async function deriveMasterKey(password: string, salt: Uint8Array, params: KdfParams): Promise<Bytes> {
  if (!isKdfAcceptable(params)) throw new Error("refusing weak or out-of-range KDF parameters");
  if (salt.length < SALT_BYTES) throw new Error("salt too short");
  if (!password) throw new Error("empty password");
  const mk = await argon2id({
    password: password.normalize("NFKC"),
    salt,
    memorySize: params.m,
    iterations: params.t,
    parallelism: params.p,
    hashLength: KEY_BYTES,
    outputType: "binary",
  });
  return new Uint8Array(mk);
}

/** HKDF-SHA-256 with empty salt, 32-byte output. */
export async function hkdf(ikm: Uint8Array, info: string): Promise<Bytes> {
  const key = await subtle().importKey("raw", ikm as Bytes, "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: utf8(info) },
    key,
    KEY_BYTES * 8,
  );
  return new Uint8Array(bits);
}

/** MK → AK. Sent to the server at login; the server stores SHA-256(AK ∥ pepper). */
export const deriveAuthKey = (mk: Uint8Array) => hkdf(mk, LABEL.auth);
/** MK → KEK. Wraps the vault key. Never leaves the client. */
export const deriveKek = (mk: Uint8Array) => hkdf(mk, LABEL.kek);
/** WebAuthn PRF output → passkey wrapping key. */
export const derivePrfKey = (prf: Uint8Array) => hkdf(prf, LABEL.prf);

export const newVaultKey = (): Bytes => randomBytes(KEY_BYTES);

async function aesKey(raw: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  if (raw.length !== KEY_BYTES) throw new Error("key must be 32 bytes");
  return subtle().importKey("raw", raw as Bytes, "AES-GCM", false, [usage]);
}

/** AES-256-GCM. Output: base64url(version(1) ∥ nonce(12) ∥ ciphertext+tag). */
export async function wrap(key: Uint8Array, plaintext: Uint8Array, aad: string): Promise<string> {
  const nonce = randomBytes(NONCE_BYTES);
  const ct = await subtle().encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: utf8(aad), tagLength: TAG_BYTES * 8 },
    await aesKey(key, "encrypt"),
    plaintext as Bytes,
  );
  return toB64url(concat(Uint8Array.of(FORMAT_VERSION), nonce, new Uint8Array(ct)));
}

/** Inverse of wrap. Throws on wrong key, wrong AAD, tampering or unknown version. */
export async function unwrap(key: Uint8Array, blob: string, aad: string): Promise<Bytes> {
  const raw = fromB64url(blob);
  if (raw.length < 1 + NONCE_BYTES + TAG_BYTES) throw new Error("ciphertext too short");
  if (raw[0] !== FORMAT_VERSION) throw new Error("unsupported ciphertext version");
  const k = await aesKey(key, "decrypt");
  try {
    const pt = await subtle().decrypt(
      { name: "AES-GCM", iv: raw.subarray(1, 1 + NONCE_BYTES), additionalData: utf8(aad), tagLength: TAG_BYTES * 8 },
      k,
      raw.subarray(1 + NONCE_BYTES),
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error("decryption failed");
  }
}

export const wrapVaultKey = (kek: Uint8Array, vk: Uint8Array, accountId: string) =>
  wrap(kek, vk, LABEL.vkAad(accountId));
export const unwrapVaultKey = (kek: Uint8Array, wrapped: string, accountId: string) =>
  unwrap(kek, wrapped, LABEL.vkAad(accountId));

export interface EncryptedItem {
  wrapped_ik: string;
  body: string;
}

/** Fresh per-item key IK on every write; body AAD binds item id and revision. */
export async function encryptItem(
  vk: Uint8Array,
  itemId: string,
  revision: number,
  body: unknown,
): Promise<EncryptedItem> {
  const ik = randomBytes(KEY_BYTES);
  return {
    wrapped_ik: await wrap(vk, ik, LABEL.ikAad(itemId)),
    body: await wrap(ik, utf8(JSON.stringify(body)), LABEL.itemAad(itemId, revision)),
  };
}

export async function decryptItem<T = unknown>(
  vk: Uint8Array,
  itemId: string,
  revision: number,
  enc: EncryptedItem,
): Promise<T> {
  const ik = await unwrap(vk, enc.wrapped_ik, LABEL.ikAad(itemId));
  const pt = await unwrap(ik, enc.body, LABEL.itemAad(itemId, revision));
  return JSON.parse(fromUtf8(pt)) as T;
}

/** Passkey unlock: WebAuthn PRF output → PK (HKDF "cap/v1/prf") → a separate wrap of the same VK. */
export async function wrapVaultKeyForPasskey(prf: Uint8Array, vk: Uint8Array, accountId: string): Promise<string> {
  if (prf.length < 32) throw new Error("PRF output too short");
  return wrap(await derivePrfKey(prf), vk, LABEL.vkAad(accountId));
}

/**
 * #3506: the inner layer of a device's wrap for "security key PIN not required": VK under HKDF(server's half),
 * bound to the account and the wrap's id. The device seals this again under a key of its own (apps/web dkstore).
 */
export async function wrapVaultKeyForPinWrap(secret: Uint8Array, vk: Uint8Array, accountId: string, wrapId: string): Promise<string> {
  if (secret.length !== KEY_BYTES) throw new Error("wrap secret must be 32 bytes");
  return wrap(await hkdf(secret, LABEL.pinWrap), vk, LABEL.pinWrapAad(accountId, wrapId));
}

export async function unwrapVaultKeyWithPinWrap(secret: Uint8Array, wrapped: string, accountId: string, wrapId: string): Promise<Bytes> {
  if (secret.length !== KEY_BYTES) throw new Error("wrap secret must be 32 bytes");
  return unwrap(await hkdf(secret, LABEL.pinWrap), wrapped, LABEL.pinWrapAad(accountId, wrapId));
}

export async function unwrapVaultKeyWithPasskey(prf: Uint8Array, wrapped: string, accountId: string): Promise<Bytes> {
  if (prf.length < 32) throw new Error("PRF output too short");
  return unwrap(await derivePrfKey(prf), wrapped, LABEL.vkAad(accountId));
}
