// ---------- #5169: the vault stays open on its device (the browser's side of keeper.ts) ----------
//
// The open session is kept by QuickLock (packages/core/src/quicklock.ts) in this origin's IndexedDB: a reload,
// a new tab and a restart of the browser or the app find the vault open, and a lock leaves it sealed under the
// 4-digit passcode when one is set. Before, a session was kept in the tab's sessionStorage for the 15 minutes
// of the auto-lock, and never in the desktop, Android and iOS apps (keepopen.ts, gone).
//
// The tabs of one browser talk over a BroadcastChannel: a lock or a sign-out in one closes the others, and
// activity in one moves the others' timers.

import { QuickLock, idbQuickStore, quickSlot, type QuickStore } from "@cap/core";
import { client, state } from "./state.ts";
import { makeKeeper } from "./keeper.ts";

let store: QuickStore | null | undefined;
let made: { slot: string; q: QuickLock } | null = null;

function quick(): QuickLock | null {
  if (store === undefined) store = typeof indexedDB !== "undefined" && client.bindSessions ? idbQuickStore() : null;
  if (!store || !state.email) return null;
  const slot = quickSlot(location.origin, state.email);
  if (made?.slot !== slot) made = { slot, q: new QuickLock(store, client, slot) };
  return made.q;
}

const local = (): Storage | null => {
  try {
    return localStorage;
  } catch {
    return null;
  }
};

/** #5221: set by autolock.ts (lockVault). Called when this page's vault is from before a lock made in another page. */
export const elsewhere = { lock: null as (() => void) | null };

/**
 * #5218: the iOS app gives its page capVaultState and writes what the page says where its AutoFill extension
 * reads it (apps/ios/Shared/VaultStateBridge.swift): the extension keeps a session of its own, and opens from
 * it without the master password only while the app's vault is kept open. Not in the extension itself.
 */
const appState = (() => {
  try {
    if (!/CAPSecurityiOS\//.test(navigator.userAgent) || /CAPSecurityAutoFill\b/.test(navigator.userAgent)) return null;
    const b = (window as unknown as { webkit?: { messageHandlers?: { capVaultState?: { postMessage(m: string): unknown } } } }).webkit?.messageHandlers?.capVaultState;
    return b && typeof b.postMessage === "function" ? b : null;
  } catch {
    return null;
  }
})();
let said: { open: boolean; until: number | null } | null = null;
/** A lock time that moves with every tap is passed on once a minute (the extension then closes a little early, never late). */
function tellApp(open: boolean, until: number | null): void {
  if (!appState) return;
  if (said && said.open === open && (!open || said.until === until || (said.until !== null && until !== null && until >= said.until && until - said.until < 60_000))) return;
  said = { open, until: open ? until : null };
  try {
    void Promise.resolve(appState.postMessage(JSON.stringify({ op: "state", ...said }))).catch(() => {});
  } catch {}
}

export const keeper = makeKeeper({ quick, storage: local(), keyOnly: () => state.keyOnly, now: () => Date.now(), lockedElsewhere: () => elsewhere.lock?.(), state: tellApp });

/** open: the hint to set a passcode is on the list (passcode.ts) until the person answers it or the vault locks */
export const hint = { open: false };

/**
 * The desktop, Android and iOS apps load the page with ?caplock=1 when they had to lock and the page could not
 * do it itself (the security key was taken away while the page did not answer): an open session is locked
 * before anything opens. Only the apps: a link must not lock somebody's browser.
 */
export const forcedLock = (() => {
  try {
    if (!/CAPSecurity(Desktop|Android|iOS)\//.test(navigator.userAgent)) return false;
    const q = new URLSearchParams(location.search);
    if (!q.has("caplock")) return false;
    q.delete("caplock");
    const rest = q.toString();
    history.replaceState(null, "", location.pathname + (rest ? `?${rest}` : "") + location.hash);
    return true;
  } catch {
    return false;
  }
})();

// what keepopen.ts left in this browser
try {
  sessionStorage.removeItem("cap.keep");
  if (typeof indexedDB !== "undefined") indexedDB.deleteDatabase("cap-keep");
} catch {}

// the apps ask before they lock for the screen lock, sleep, a closed window or the app switcher
try {
  Object.defineProperty(globalThis, "capKeepOpen", { configurable: true, get: () => keeper.keepsOpen() });
} catch {}

// ---------- the other tabs of this browser ----------

/** lock: the vault was locked. out: signed out. open: opened again. active: somebody is using the vault. */
export type TabNews = "lock" | "out" | "open" | "active";
const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("cap-quick") : null;
const mine = () => state.email.trim().toLowerCase();

export function tellTabs(news: TabNews): void {
  try {
    channel?.postMessage({ news, email: mine() });
  } catch {}
}

export function onTabs(f: (news: TabNews) => void): void {
  channel?.addEventListener("message", (e: MessageEvent) => {
    const m = e.data as { news?: unknown; email?: unknown } | null;
    if (!m || m.email !== mine()) return;
    if (m.news === "lock" || m.news === "out" || m.news === "open" || m.news === "active") f(m.news);
  });
}
