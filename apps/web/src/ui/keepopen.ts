// ---------- keep the vault open across a reload (browser tabs only) ----------
//
// Without this, reloading the page drops the keys and the session token, and the
// user signs in again. Here an unlocked session is written to this tab's
// sessionStorage, sealed with AES-GCM under a key that is generated as
// non-extractable and kept in IndexedDB (the page can use it but never read it
// out; sessionStorage alone does not open it). It is honoured only until the
// auto-lock deadline (AUTO_LOCK_MS after the last key press, click or touch) and
// is wiped by every lock and sign-out. Closing the tab drops sessionStorage.
//
// A session bound to this browser (監査 T-59) is signed with a key pair whose private half cannot be read
// out: it is kept in the same IndexedDB record as the sealing key (a CryptoKey is stored as is), so a reload
// in this browser keeps using the session, and the sealed copy alone is useless anywhere else.
//
// The desktop, Android and iOS apps lock by reloading the page (screen off,
// sleep, app switcher): they never keep a session.

import type { KeptSession } from "@cap/core";
import { AUTO_LOCK_MS } from "../config.ts";
import { client, state } from "./state.ts";

const SS_KEY = "cap.keep";
const DB = "cap-keep";
const STORE = "keys";

type Sealed = { id: string; iv: string; ct: string; email: string; until: number };

export const keepAllowed = (): boolean =>
  !/CAPSecurity(Desktop|Android|iOS)\//.test(navigator.userAgent) && typeof indexedDB !== "undefined" && typeof sessionStorage !== "undefined";

const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function db(): Promise<IDBDatabase> {
  return new Promise((ok, fail) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => ok(r.result);
    r.onerror = () => fail(r.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
  const d = await db();
  try {
    return await new Promise<T | undefined>((ok, fail) => {
      const t = d.transaction(STORE, mode);
      const req = f(t.objectStore(STORE));
      t.oncomplete = () => ok(req ? req.result : undefined);
      t.onerror = () => fail(t.error);
      t.onabort = () => fail(t.error);
    });
  } finally {
    d.close();
  }
}

function readSealed(): Sealed | null {
  try {
    const s = JSON.parse(sessionStorage.getItem(SS_KEY) ?? "null") as Sealed | null;
    return s && typeof s.id === "string" && typeof s.ct === "string" && typeof s.until === "number" ? s : null;
  } catch {
    return null;
  }
}

/** Seals the open session into this tab. Called after unlock and after each sync. */
export async function keepSession(): Promise<void> {
  if (!keepAllowed()) return;
  const s = client.exportSession();
  if (!s) return;
  const old = readSealed();
  const id = crypto.randomUUID();
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(s));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  plain.fill(0);
  // a sync while idle must not move the deadline: only activity does (touchKept)
  const until = old?.until ?? Date.now() + AUTO_LOCK_MS;
  await tx("readwrite", (st) => {
    st.put({ key, until, proof: client.sessionKey }, id);
    if (old) st.delete(old.id);
  });
  sessionStorage.setItem(SS_KEY, JSON.stringify({ id, iv: b64(iv), ct: b64(ct), email: state.email, until } satisfies Sealed));
  void sweep();
}

/** Moves the deadline on: AUTO_LOCK_MS from now (activity, and when the page is left). */
export function touchKept(): void {
  const s = readSealed();
  if (!s) return;
  s.until = Date.now() + AUTO_LOCK_MS;
  try {
    sessionStorage.setItem(SS_KEY, JSON.stringify(s));
  } catch {}
}

/** #3349: whether this tab may hold a kept session (no storage is opened): then the first screen waits for the server. */
export const mayHaveKept = (): boolean => keepAllowed() && !!readSealed();

/** Opens the kept session if it is still within its deadline. true: the client is unlocked. */
export async function restoreKept(): Promise<boolean> {
  if (!keepAllowed()) return false;
  const s = readSealed();
  if (!s) return false;
  try {
    if (s.until <= Date.now()) throw new Error("expired");
    const rec = await tx<{ key: CryptoKey; until: number; proof?: CryptoKeyPair | null } | undefined>("readonly", (st) => st.get(s.id));
    if (!rec?.key) throw new Error("no key");
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(s.iv) }, rec.key, unb64(s.ct)));
    const kept = JSON.parse(new TextDecoder().decode(plain)) as KeptSession;
    plain.fill(0);
    if (!client.restoreSession(kept, rec.proof ?? null)) throw new Error("unusable");
    state.email = s.email;
    return true;
  } catch {
    await forgetKept();
    return false;
  }
}

/** Wipes the kept session (lock, sign-out, auto-lock). */
export async function forgetKept(): Promise<void> {
  const s = readSealed();
  try {
    sessionStorage.removeItem(SS_KEY);
  } catch {}
  if (!s || !keepAllowed()) return;
  try {
    await tx("readwrite", (st) => {
      st.delete(s.id);
    });
  } catch {}
}

/** Drops keys of tabs that were closed while unlocked, once past their deadline. */
async function sweep(): Promise<void> {
  try {
    const now = Date.now();
    const mine = readSealed()?.id;
    await tx("readwrite", (st) => {
      const c = st.openCursor();
      c.onsuccess = () => {
        const cur = c.result;
        if (!cur) return;
        const v = cur.value as { until?: number };
        // another open tab may still be using its key: give it a day past the deadline
        if (cur.key !== mine && (typeof v.until !== "number" || v.until + 24 * 3600 * 1000 < now)) cur.delete();
        cur.continue();
      };
    });
  } catch {}
}
