// Vault manifest (監査 T-10): rollback and withholding detection.
//
// Every row is AEAD-bound to its id and revision, so the server cannot change
// one. It could still hand out an older but consistent copy of a vault (all
// rows as they were last week), or leave rows out of /api/sync. Against that,
// a client signs what it saw after each write:
//
//   hash = SHA-256( for each live row, sorted by id: "<id>:<revision>\n" )
//   mac  = HMAC-SHA-256( HKDF(VK, "cap/v1/manifest"),
//                        "cap/v1/manifest|<vault id>|<key_gen>|<seq>|<hash>" )
//
// and stores { seq, key_gen, hash, mac } on the server (PUT /api/manifest). The
// server accepts it only for the vault's current max seq, so a manifest always
// describes one exact state. sync() then checks what it gets:
//
//   1. the MAC does not verify                       → RollbackDetected("mac")
//   2. its seq is below the highest seq this device   → RollbackDetected("seq")
//      has already verified (kept in a ManifestSeqStore)
//   3. it signs a seq the server did not send rows up to, or the rows at its seq
//      do not hash to it                              → RollbackDetected("items")
//   4. there is no manifest but this device saw one   → RollbackDetected("missing")
//
// "Live" = not a tombstone (items in the trash count: they can be restored).
// The key is the vault's key (personal: VK; shared: the vault key of that
// key_gen), so only members can sign. The server never learns the key.
import { hkdf } from "./crypto.ts";
import { type Bytes, fromB64url, toB64url, toHex, utf8 } from "./encoding.ts";

export const MANIFEST_LABEL = "cap/v1/manifest";

/** As stored on the server and sent in /api/sync (`manifest`). */
export interface VaultManifest {
  seq: number;
  key_gen: number;
  /** hex SHA-256 of the live (id, revision) list */
  hash: string;
  /** base64url HMAC-SHA-256 */
  mac: string;
}

export type RollbackReason = "mac" | "seq" | "items" | "missing";

/** The server served an older or incomplete copy of a vault than the one its members signed. */
export class RollbackDetected extends Error {
  readonly vaultId: string;
  readonly reason: RollbackReason;
  constructor(vaultId: string, reason: RollbackReason) {
    super(`the server returned an older or incomplete copy of this vault (${reason}): do not trust what it shows, and tell the operator`);
    this.name = "RollbackDetected";
    this.vaultId = vaultId;
    this.reason = reason;
  }
}

const subtle = () => globalThis.crypto.subtle;

/** hex SHA-256 over the live rows, sorted by id. */
export async function itemsHash(revs: Iterable<readonly [string, number]>): Promise<string> {
  const lines = [...revs].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).map(([id, rev]) => `${id}:${rev}\n`);
  return toHex(new Uint8Array(await subtle().digest("SHA-256", utf8(lines.join("")))));
}

function macInput(vaultId: string, keyGen: number, seq: number, hash: string): Bytes {
  return utf8(`${MANIFEST_LABEL}|${vaultId}|${keyGen}|${seq}|${hash}`);
}

async function macKey(vaultKey: Uint8Array, usage: "sign" | "verify"): Promise<CryptoKey> {
  const raw = await hkdf(vaultKey, MANIFEST_LABEL);
  try {
    return await subtle().importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [usage]);
  } finally {
    raw.fill(0);
  }
}

/** Signs one vault state. */
export async function signManifest(vaultKey: Uint8Array, vaultId: string, keyGen: number, seq: number, hash: string): Promise<VaultManifest> {
  const key = await macKey(vaultKey, "sign");
  const mac = new Uint8Array(await subtle().sign("HMAC", key, macInput(vaultId, keyGen, seq, hash)));
  return { seq, key_gen: keyGen, hash, mac: toB64url(mac) };
}

/** Whether the manifest's fields are well formed and its MAC verifies under this vault key (constant time). */
export async function verifyManifest(vaultKey: Uint8Array, vaultId: string, m: unknown): Promise<boolean> {
  if (!isManifest(m)) return false;
  let mac: Bytes;
  try {
    mac = fromB64url(m.mac);
  } catch {
    return false;
  }
  if (mac.length !== 32) return false;
  const key = await macKey(vaultKey, "verify");
  return subtle().verify("HMAC", key, mac, macInput(vaultId, m.key_gen, m.seq, m.hash));
}

export function isManifest(m: unknown): m is VaultManifest {
  const o = m as Partial<VaultManifest> | null;
  return (
    !!o &&
    typeof o === "object" &&
    Number.isSafeInteger(o.seq) &&
    o.seq! >= 0 &&
    Number.isSafeInteger(o.key_gen) &&
    o.key_gen! >= 0 &&
    typeof o.hash === "string" &&
    /^[0-9a-f]{64}$/.test(o.hash) &&
    typeof o.mac === "string" &&
    /^[A-Za-z0-9_-]{43}$/.test(o.mac)
  );
}

/**
 * Where an app keeps, per vault, the highest manifest seq this device has
 * verified (same shape as DeviceKeyStore). Kept across restarts it catches a
 * server that later serves an older copy; in memory it still does within a session.
 */
export interface ManifestSeqStore {
  get(vaultId: string): Promise<number | null> | number | null;
  set(vaultId: string, seq: number): Promise<void> | void;
  remove(vaultId: string): Promise<void> | void;
}

/** A store in memory (the default; tests, one-off CLI runs). */
export function memoryManifestSeqs(init: Record<string, number> = {}): ManifestSeqStore {
  const m = new Map(Object.entries(init));
  return {
    get: (v) => m.get(v) ?? null,
    set: (v, s) => void m.set(v, s),
    remove: (v) => void m.delete(v),
  };
}
