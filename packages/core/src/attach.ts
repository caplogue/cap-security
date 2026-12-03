// File attachments (v0.13). docs/DESIGN.md §2 "Attachments".
//
// Every file gets its own random key FK. The file is encrypted on the device
// (AES-256-GCM, AAD "cap/v1/file|<attachment id>") and only the ciphertext goes
// to the server, which stores it under the random attachment id. FK, the file
// name and the media type travel inside the item body, which is encrypted under
// the item key IK — so the server never learns the content, the name or the type
// (only the ciphertext size and which item it hangs on).
import { type Bytes, concat, fromB64url, newId, randomBytes, toB64url, utf8 } from "./encoding.ts";
import { FORMAT_VERSION } from "./crypto.ts";

const NONCE_BYTES = 12;
const TAG_BYTES = 16;
/** Bytes the encryption adds to a file: version(1) + nonce(12) + tag(16). */
export const FILE_OVERHEAD = 1 + NONCE_BYTES + TAG_BYTES;

export const fileAad = (attachmentId: string) => `cap/v1/file|${attachmentId}`;

/** What the item body keeps about one attachment. Never sent in clear. */
export interface AttachmentRef {
  id: string;
  name: string;
  type: string;
  /** plaintext size in bytes */
  size: number;
  /** FK, base64url */
  key: string;
}

async function aes(raw: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey("raw", raw as Bytes, "AES-GCM", false, [usage]);
}

/** Encrypts a file under a fresh FK. Returns the ref (for the item body) and the ciphertext (for the server). */
export async function encryptFile(
  data: Uint8Array,
  name: string,
  type = "application/octet-stream",
  attachmentId: string = newId(),
): Promise<{ ref: AttachmentRef; blob: Bytes }> {
  const fk = randomBytes(32);
  const nonce = randomBytes(NONCE_BYTES);
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: utf8(fileAad(attachmentId)), tagLength: TAG_BYTES * 8 },
    await aes(fk, "encrypt"),
    data as Bytes,
  );
  return {
    ref: { id: attachmentId, name, type, size: data.length, key: toB64url(fk) },
    blob: concat(Uint8Array.of(FORMAT_VERSION), nonce, new Uint8Array(ct)),
  };
}

/** Inverse of encryptFile. Throws on a wrong key, a swapped attachment id or tampering. */
export async function decryptFile(ref: Pick<AttachmentRef, "id" | "key">, blob: Uint8Array): Promise<Bytes> {
  if (blob.length < FILE_OVERHEAD) throw new Error("ciphertext too short");
  if (blob[0] !== FORMAT_VERSION) throw new Error("unsupported ciphertext version");
  const fk = fromB64url(ref.key);
  if (fk.length !== 32) throw new Error("bad file key");
  try {
    const pt = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: blob.subarray(1, 1 + NONCE_BYTES) as Bytes, additionalData: utf8(fileAad(ref.id)), tagLength: TAG_BYTES * 8 },
      await aes(fk, "decrypt"),
      blob.subarray(1 + NONCE_BYTES) as Bytes,
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error("decryption failed");
  }
}
