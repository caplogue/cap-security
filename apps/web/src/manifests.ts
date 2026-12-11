// 監査 T-10: the highest vault-manifest seq this browser has verified, per vault
// (core ManifestSeqStore). Kept in IndexedDB so a server that later serves an
// older copy is caught after a reload or on the next day too. Only numbers and
// vault ids: nothing secret. When storage is not available it falls back to
// memory (the check still works within the session).
import type { ManifestSeqStore } from "@cap/core";

const DB = "cap-manifests";
const STORE = "seqs";
const memory = new Map<string, number>();

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function run<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = f(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

export const browserManifestSeqs: ManifestSeqStore = {
  async get(vaultId) {
    let kept: number | null = null;
    try {
      const v = await run("readonly", (s) => s.get(vaultId));
      kept = typeof v === "number" && Number.isSafeInteger(v) ? v : null;
    } catch {
      /* storage blocked */
    }
    const m = memory.get(vaultId) ?? null;
    return kept === null ? m : m === null ? kept : Math.max(kept, m);
  },
  async set(vaultId, seq) {
    memory.set(vaultId, Math.max(seq, memory.get(vaultId) ?? 0));
    try {
      await run("readwrite", (s) => s.put(seq, vaultId));
    } catch {
      /* kept in memory */
    }
  },
  async remove(vaultId) {
    memory.delete(vaultId);
    try {
      await run("readwrite", (s) => s.delete(vaultId));
    } catch {}
  },
};
