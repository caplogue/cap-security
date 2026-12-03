// The opt-in offline copy on this device (v0.17). One record per instance
// origin in IndexedDB; it holds only what the server holds (OfflineSnapshot:
// ciphertext, wrapped keys, KDF parameters). See docs/THREAT_MODEL.md C13.
import type { OfflineSnapshot } from "@cap/core";

const DB = "cap-offline";
const STORE = "snapshots";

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

/** The copy kept for this instance, or null (none, or storage not available). */
export async function loadSnapshot(): Promise<OfflineSnapshot | null> {
  try {
    const s = (await run("readonly", (st) => st.get(location.origin))) as OfflineSnapshot | undefined;
    return s && s.v === 1 ? s : null;
  } catch {
    return null;
  }
}

export function saveSnapshot(s: OfflineSnapshot): Promise<unknown> {
  return run("readwrite", (st) => st.put(s, location.origin));
}

export async function clearSnapshot(): Promise<void> {
  await run("readwrite", (st) => st.delete(location.origin));
}
