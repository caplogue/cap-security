// Device keys (v0.22) kept by the extension, per account email.
// 監査 T-35: they are not written to storage.local as plain text. Each one is
// sealed with AES-GCM under a key that is made once, with extractable:false,
// and kept in the extension's IndexedDB (a CryptoKey can be stored there but
// its bytes can never be read back out). storage.local holds only
// { v, iv, ct } under "dk:<email>"; the email is the additional data, so a
// sealed key copied to another account's slot does not open.
// A plain string under "dk:" (written by versions before this) is sealed on
// the first read and the plain copy is removed.
import type { DeviceKeyStore } from "@cap/core";

export interface KvStore {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

export interface SealedDeviceKey {
  v: 1;
  iv: string;
  ct: string;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export const deviceKeySlot = (email: string) => `dk:${email.trim().toLowerCase()}`;

const isSealed = (v: unknown): v is SealedDeviceKey =>
  !!v && typeof v === "object" && (v as SealedDeviceKey).v === 1 && typeof (v as SealedDeviceKey).iv === "string" && typeof (v as SealedDeviceKey).ct === "string";

export async function sealDeviceKey(wrap: CryptoKey, slot: string, key: string): Promise<SealedDeviceKey> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(slot) }, wrap, enc.encode(key)));
  return { v: 1, iv: b64(iv), ct: b64(ct) };
}

export async function openDeviceKey(wrap: CryptoKey, slot: string, s: SealedDeviceKey): Promise<string | null> {
  try {
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(s.iv), additionalData: enc.encode(slot) }, wrap, unb64(s.ct));
    return dec.decode(pt);
  } catch {
    return null;
  }
}

/** A DeviceKeyStore over `kv` (storage.local) whose values are sealed with the key `wrapKey` gives. */
export function sealedDeviceKeys(kv: KvStore, wrapKey: () => Promise<CryptoKey>): DeviceKeyStore {
  return {
    get: async (email) => {
      const slot = deviceKeySlot(email);
      const v = (await kv.get([slot]))[slot];
      if (typeof v === "string") {
        // an older version kept it in plain text: seal it now and drop the plain copy
        await kv.set({ [slot]: await sealDeviceKey(await wrapKey(), slot, v) });
        return v;
      }
      if (!isSealed(v)) return null;
      // null when the wrapping key is gone (site data cleared): the account then asks for the device key again
      return openDeviceKey(await wrapKey(), slot, v);
    },
    set: async (email, key) => {
      const slot = deviceKeySlot(email);
      await kv.set({ [slot]: await sealDeviceKey(await wrapKey(), slot, key) });
    },
    remove: async (email) => void (await kv.remove(deviceKeySlot(email))),
  };
}

const DB = "cap-keys";
const STORE = "keys";
const WRAP_ID = "device-key-wrap";

function idb<T>(run: (s: IDBObjectStore) => IDBRequest<T>, mode: IDBTransactionMode): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction(STORE, mode);
      const r = run(tx.objectStore(STORE));
      tx.oncomplete = () => {
        db.close();
        resolve(r.result);
      };
      tx.onerror = tx.onabort = () => {
        db.close();
        reject(tx.error ?? r.error);
      };
    };
  });
}

let wrapping: Promise<CryptoKey> | null = null;

/** The extension's wrapping key: made once with extractable:false and kept in IndexedDB. */
export function idbWrapKey(): Promise<CryptoKey> {
  wrapping ??= (async () => {
    const have = await idb<unknown>((s) => s.get(WRAP_ID), "readonly");
    if (have instanceof CryptoKey) return have;
    const k = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await idb((s) => s.put(k, WRAP_ID), "readwrite");
    return k;
  })().catch((e) => {
    wrapping = null;
    throw e;
  });
  return wrapping;
}
