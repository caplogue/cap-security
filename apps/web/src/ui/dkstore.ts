// ---------- device keys in this browser (v0.22, 監査 T-24) ----------
//
// The device key used to sit in localStorage as plain text (cap.dk:<email>), where
// any script on the origin, a browser extension with page access or a copied
// profile could read it. Now it is sealed with AES-GCM under a key generated as
// non-extractable and kept in IndexedDB (DB "cap-dk"): the page can use that key
// but never read it out, so a copied value alone does not open anything.
// The email is bound as additional data, so a sealed value moved to another
// account's slot does not decrypt.
//
// A value still in localStorage from before is sealed into IndexedDB and removed
// from localStorage on the first read. Where IndexedDB or WebCrypto does not work
// (some in-app web views, private modes), it falls back to localStorage as before.

import type { DeviceKeyStore, PinWrap } from "@cap/core";

const DB = "cap-dk";
const WRAP = "wrap";
const KEYS = "keys";
/** #3506: this device's wraps for "security key PIN not required", sealed like the device key */
const PINS = "pins";
const WRAP_ID = "k1";
type Sealed = { v: 1; iv: Uint8Array<ArrayBuffer>; ct: ArrayBuffer };

export const dkSlot = (email: string) => `cap.dk:${email.trim().toLowerCase()}`;
const enc = new TextEncoder();
const dec = new TextDecoder();

function open(): Promise<IDBDatabase> {
  return new Promise((ok, fail) => {
    // version 2 (#3506) adds PINS; a database from version 1 keeps its key and device keys
    const r = indexedDB.open(DB, 2);
    r.onupgradeneeded = () => {
      for (const s of [WRAP, KEYS, PINS]) if (!r.result.objectStoreNames.contains(s)) r.result.createObjectStore(s);
    };
    r.onsuccess = () => ok(r.result);
    r.onerror = () => fail(r.error);
    r.onblocked = () => fail(new Error("The device key store is in use by another tab. Close the other tabs and try again."));
  });
}

async function req<T>(store: string, mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await open();
  try {
    return await new Promise<T>((ok, fail) => {
      const t = d.transaction(store, mode);
      const r = f(t.objectStore(store));
      t.oncomplete = () => ok(r.result);
      t.onerror = () => fail(t.error);
      t.onabort = () => fail(t.error);
    });
  } finally {
    d.close();
  }
}

let wrapKey: Promise<CryptoKey> | null = null;
/** The non-extractable AES-GCM key; made once per browser profile. */
function wrap(): Promise<CryptoKey> {
  wrapKey ??= (async () => {
    const have = await req<CryptoKey | undefined>(WRAP, "readonly", (s) => s.get(WRAP_ID));
    if (have) return have;
    const k = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    // add (not put): when two tabs race, the second fails and reads the first one's key
    try {
      await req(WRAP, "readwrite", (s) => s.add(k, WRAP_ID));
      return k;
    } catch {
      const k2 = await req<CryptoKey | undefined>(WRAP, "readonly", (s) => s.get(WRAP_ID));
      if (!k2) throw new Error("This browser could not keep the device key safely.");
      return k2;
    }
  })();
  wrapKey.catch(() => (wrapKey = null));
  return wrapKey;
}

async function seal(email: string, key: string, slot = dkSlot(email)): Promise<Sealed> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(slot) }, await wrap(), enc.encode(key));
  return { v: 1, iv, ct };
}
async function unseal(email: string, s: Sealed, slot = dkSlot(email)): Promise<string> {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: s.iv, additionalData: enc.encode(slot) }, await wrap(), s.ct);
  return dec.decode(pt);
}

const ls = {
  get: (email: string) => {
    try { return localStorage.getItem(dkSlot(email)); } catch { return null; }
  },
  set: (email: string, key: string) => localStorage.setItem(dkSlot(email), key),
  remove: (email: string) => {
    try { localStorage.removeItem(dkSlot(email)); } catch {}
  },
};

let usable: Promise<boolean> | null = null;
/** IndexedDB with a working non-extractable key in this browser / web view. */
export function sealedUsable(): Promise<boolean> {
  usable ??= (async () => {
    try {
      if (typeof indexedDB === "undefined" || !crypto?.subtle) return false;
      const probe = await seal("probe@cap", "probe");
      return (await unseal("probe@cap", probe)) === "probe";
    } catch {
      return false;
    }
  })();
  return usable;
}

export const sealedDeviceKeys: DeviceKeyStore = {
  async get(email) {
    if (!(await sealedUsable())) return ls.get(email);
    const slot = dkSlot(email);
    const s = await req<Sealed | undefined>(KEYS, "readonly", (st) => st.get(slot));
    if (s) {
      ls.remove(email); // a stale plain copy never stays next to the sealed one
      try {
        return await unseal(email, s);
      } catch {
        return null; // sealed under another profile's key or damaged: ask for the device key again
      }
    }
    const old = ls.get(email);
    if (old === null) return null;
    // move the plain value from before into IndexedDB, then drop it from localStorage
    try {
      const sealed = await seal(email, old);
      await req(KEYS, "readwrite", (st) => st.put(sealed, slot));
      ls.remove(email);
    } catch {} // keep the plain copy if the move failed; the next read tries again
    return old;
  },
  async set(email, key) {
    if (!(await sealedUsable())) return ls.set(email, key);
    const s = await seal(email, key);
    await req(KEYS, "readwrite", (st) => st.put(s, dkSlot(email)));
    ls.remove(email);
  },
  async remove(email) {
    ls.remove(email);
    if (await sealedUsable()) await req(KEYS, "readwrite", (st) => st.delete(dkSlot(email))).catch(() => undefined);
  },
};

// ---------- #3506: this device's wrap for "security key PIN not required" ----------
//
// The vault key under the server's half (packages/core wrapVaultKeyForPinWrap), sealed again here under the
// same non-extractable key. Only sealed: where IndexedDB or WebCrypto does not work, nothing is kept (and the
// PIN is asked each time), so the copy is never readable by a script on the origin or from a copied profile.

export const pinSlot = (email: string) => `cap.pin:${email.trim().toLowerCase()}`;

export const pinWraps = {
  async get(email: string): Promise<PinWrap | null> {
    if (!(await sealedUsable())) return null;
    const s = await req<Sealed | undefined>(PINS, "readonly", (st) => st.get(pinSlot(email)));
    if (!s) return null;
    try {
      const w = JSON.parse(await unseal(email, s, pinSlot(email))) as Partial<PinWrap>;
      return typeof w.id === "string" && typeof w.wrapped === "string" ? { id: w.id, wrapped: w.wrapped } : null;
    } catch {
      return null;
    }
  },
  async set(email: string, w: PinWrap): Promise<void> {
    if (!(await sealedUsable())) return;
    const s = await seal(email, JSON.stringify({ id: w.id, wrapped: w.wrapped }), pinSlot(email));
    await req(PINS, "readwrite", (st) => st.put(s, pinSlot(email)));
  },
  async remove(email: string): Promise<void> {
    if (await sealedUsable()) await req(PINS, "readwrite", (st) => st.delete(pinSlot(email))).catch(() => undefined);
  },
};
