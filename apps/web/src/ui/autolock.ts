// ---------- auto-lock ----------

import { syncOsPasskeys } from "./passkeysync.ts";
import { type ItemBody, RollbackDetected, applySync, itemKey } from "@cap/core";
import { syncRollbackBand } from "./rollback.ts";
import { client, items, state, trash } from "./state.ts";
import { keepOfflineCopy, renderOffline } from "./offline.ts";
import { renderAuth, renderLocked, resume } from "./screens.ts";
import { replaceAt } from "./router.ts";
import { elsewhere, hint, keeper, onTabs, tellTabs } from "./quick.ts";
import { afterUnlock } from "./install.ts";
import { forgetDraft } from "./draft.ts";
import { keyPullOff } from "./keypull.ts";
import { stopApprovals } from "./approvals.ts";
import { h } from "./dom.ts";

// #5169: the vault locks by itself only when the person chose a time (Security → Lock and passcode); a key-only
// account keeps its 15 minutes (keeper.ts). Armed = the vault is open, with or without a timer.
let armed = false;
/** when the vault locks without activity; null: it does not lock by itself */
let lockAt: number | null = null;
let lockTimer: ReturnType<typeof setTimeout> | undefined;
let warnTimer: ReturnType<typeof setTimeout> | undefined;
let lastReset = 0;
/** #3374 (点検 H-6): how long before the lock the page says it is coming */
export const LOCK_WARN_MS = 60 * 1000;

/** Whether the vault is open on this page (the keys are in memory). */
export const isArmed = (): boolean => armed;

const idleReason = () => `Locked after ${keeper.minutes()} minutes without activity.`;

/** `tell`: false when another tab said it is in use (it must not be told back). */
export function armAutoLock(tell = true) {
  clearTimeout(lockTimer);
  clearTimeout(warnTimer);
  hideLockWarning();
  lockTimer = warnTimer = undefined;
  lastReset = Date.now();
  armed = true;
  const ms = keeper.lockMs();
  lockAt = ms === null ? null : lastReset + ms;
  // the kept session (quick.ts) locks at the same time as this page
  keeper.touch(lockAt);
  if (ms === null) return;
  if (tell) tellTabs("active");
  warnTimer = setTimeout(showLockWarning, Math.max(0, ms - LOCK_WARN_MS));
  lockTimer = setTimeout(() => lockVault(idleReason()), ms);
}
export function disarmAutoLock() {
  clearTimeout(lockTimer);
  clearTimeout(warnTimer);
  hideLockWarning();
  lockTimer = undefined;
  warnTimer = undefined;
  lockAt = null;
  armed = false;
  hint.open = false;
}
function showLockWarning() {
  if (lockTimer === undefined || document.querySelector('[data-testid="autolock-warn"]')) return;
  const keep = h("button", { type: "button", class: "primary", "data-testid": "autolock-keep" }, "Do not lock yet");
  keep.addEventListener("click", () => armAutoLock());
  document.body.append(
    h("div", { role: "alert", class: "notice toast", "data-testid": "autolock-warn" },
      h("p", {}, "The vault locks in 1 minute without activity. Scrolling, typing or a tap keeps it open."),
      h("div", { class: "row end" }, keep),
    ),
  );
}
function hideLockWarning() {
  document.querySelector('[data-testid="autolock-warn"]')?.remove();
}
// #3374: scrolling (a wheel, a touch scroll, the keyboard) counts as activity too
for (const ev of ["pointerdown", "keydown", "touchstart", "wheel", "scroll"]) {
  addEventListener(
    ev,
    () => {
      if (!armed) return;
      // Re-arm at most every few seconds; at once while the warning is up.
      if (Date.now() - lastReset > 5000 || document.querySelector('[data-testid="autolock-warn"]')) armAutoLock();
    },
    { passive: true, capture: true },
  );
}
// a timer does not run while the device sleeps or the tab is frozen: the clock is read when the page is back
// (not a page that was left: main.ts dropped its keys, and loads it again when it comes back)
let left = false;
addEventListener("pagehide", () => (left = true));
const lockIfDue = () => {
  if (armed && !left && lockAt !== null && Date.now() >= lockAt) lockVault(idleReason());
};
addEventListener("focus", lockIfDue);
if (typeof document !== "undefined") document.addEventListener("visibilitychange", lockIfDue);
// the time was changed in another tab
addEventListener("storage", (e) => {
  if (armed && e.key === "cap.autoLock") armAutoLock(false);
});

/** `told`: another tab locked or signed out first (it must not be told back). */
// #5221: a save refused because another page locked the vault (this page missed the message between the tabs)
elsewhere.lock = () => lockVault("", true);

export function lockVault(reason = "", told = false) {
  disarmAutoLock();
  stopApprovals();
  keyPullOff();
  // before client.lock(): the open session is sealed under the passcode, or dropped when there is none
  const sealed = keeper.lock();
  forgetDraft();
  const wasOffline = client.isOffline;
  client.lock();
  if (!told && client.token) tellTabs("lock");
  syncRollbackBand();
  items.clear();
  trash.clear();
  unreadable.clear();
  emergencyVaults.clear();
  state.cursors = {};
  state.query = "";
  if (wasOffline) void renderOffline(reason);
  else if (client.token) renderLocked(reason);
  else renderAuth("signin", reason);
  // the screen above asks for the passcode this device had; it could not seal this session: the master password
  void sealed.then((ok) => {
    if (!ok && !armed && document.querySelector('[data-testid="passcode"]')) renderLocked(reason);
  });
}

// the apps' "Lock" (the tray, a security key taken away) goes through the page, so the session is sealed first
(globalThis as { capLock?: () => boolean }).capLock = () => {
  if (!armed) return false;
  lockVault();
  return true;
};

export async function signOut() {
  disarmAutoLock();
  stopApprovals();
  keyPullOff();
  // while the session still answers: the server drops its half of the passcode
  await keeper.forget(true);
  tellTabs("out");
  forgetDraft();
  try {
    await client.logout();
  } catch {
    client.token = null;
    client.lock();
  }
  syncRollbackBand();
  items.clear();
  trash.clear();
  emergencyVaults.clear();
  state.cursors = {};
  state.query = "";
  // the next sign-in starts at the list, not on the page the last person had open
  replaceAt("/");
  renderAuth("signin");
}

// ---------- the other tabs of this browser (quick.ts) ----------
let reopening = false;
onTabs((news) => {
  const lockedShown = () => !armed && !!document.querySelector('[data-testid="locked"]');
  if (news === "active") {
    if (armed) armAutoLock(false);
  } else if (news === "lock") {
    if (armed) lockVault("", true);
  } else if (news === "out") {
    if (!armed && !lockedShown()) return;
    client.token = null;
    if (armed) lockVault("", true);
    else renderAuth("signin");
  } else if (lockedShown() && !reopening) {
    // opened again in another tab: this one opens from the kept session too
    reopening = true;
    void (async () => {
      try {
        if ((await keeper.restore()) !== "open" || !lockedShown()) return;
        await client.reloadVaults();
        await afterUnlock();
        resume();
      } catch {
        if (!armed) client.lock();
      } finally {
        reopening = false;
      }
    })();
  }
});

/** Forgets items of vaults this account no longer belongs to (removed from a shared vault). */
function dropUnknownVaults() {
  const known = new Set(client.vaults().map((v) => v.id));
  for (const [k, it] of items) if (!known.has(it.vault_id)) items.delete(k);
  for (const [k, it] of trash) if (!known.has(it.vault_id)) trash.delete(k);
}

/** Vault ids opened through emergency access (another account's personal vault). */
export const emergencyVaults = new Set<string>();

/** Items the server holds but this device could not decrypt ("<vault id>/<item id>"). */
export const unreadable = new Set<string>();

export async function load(full: boolean) {
  let r: Awaited<ReturnType<typeof client.sync<ItemBody>>>;
  try {
    r = await client.sync(full ? {} : state.cursors);
  } catch (e) {
    // 監査 T-10: an older or incomplete copy. Nothing from it is shown or kept offline, the
    // vault stays open (so the band can be read) and every write is refused by the client.
    if (!(e instanceof RollbackDetected)) throw e;
    syncRollbackBand(e);
    return;
  }
  syncRollbackBand();
  // keyed by (vault, id): an item id alone could be reused by a co-member of a shared vault.
  // Emergency vaults are shown only in Security → Emergency access.
  applySync(items, r.items, (v) => emergencyVaults.has(v));
  if (full) trash.clear();
  for (const it of r.items) {
    if (emergencyVaults.has(it.vault_id)) continue;
    if (it.trashed && it.body) trash.set(itemKey(it), it);
    else trash.delete(itemKey(it));
  }
  dropUnknownVaults();
  if (full) unreadable.clear();
  for (const it of r.items) unreadable.delete(itemKey(it));
  for (const u of r.unreadable) if (!emergencyVaults.has(u.vault_id)) unreadable.add(itemKey(u));
  state.cursors = r.cursors;
  syncOsPasskeys();
  void keepOfflineCopy();
  // vault keys can change with a sync (a shared vault joined or re-keyed): seal them again
  void keeper.keep().catch(() => {});
}
