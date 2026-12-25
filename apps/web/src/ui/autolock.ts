// ---------- auto-lock ----------

import { syncOsPasskeys } from "./passkeysync.ts";
import { type ItemBody, RollbackDetected, applySync, itemKey } from "@cap/core";
import { syncRollbackBand } from "./rollback.ts";
import { AUTO_LOCK_MS } from "../config.ts";
import { client, items, state, trash } from "./state.ts";
import { keepOfflineCopy, renderOffline } from "./offline.ts";
import { renderAuth, renderLocked } from "./screens.ts";
import { replaceAt } from "./router.ts";
import { forgetKept, keepSession, touchKept } from "./keepopen.ts";
import { forgetDraft } from "./draft.ts";
import { keyPullOff } from "./keypull.ts";
import { stopApprovals } from "./approvals.ts";
import { h } from "./dom.ts";

export let lockTimer: ReturnType<typeof setTimeout> | undefined;
let warnTimer: ReturnType<typeof setTimeout> | undefined;
let lastReset = 0;
/** #3374 (点検 H-6): how long before the lock the page says it is coming */
export const LOCK_WARN_MS = 60 * 1000;

export function armAutoLock() {
  clearTimeout(lockTimer);
  clearTimeout(warnTimer);
  hideLockWarning();
  lastReset = Date.now();
  // a reload within the same window reopens the vault (keepopen.ts): its deadline moves with the timer
  touchKept();
  warnTimer = setTimeout(showLockWarning, Math.max(0, AUTO_LOCK_MS - LOCK_WARN_MS));
  lockTimer = setTimeout(() => lockVault("Locked after 15 minutes without activity."), AUTO_LOCK_MS);
}
export function disarmAutoLock() {
  clearTimeout(lockTimer);
  clearTimeout(warnTimer);
  hideLockWarning();
  lockTimer = undefined;
  warnTimer = undefined;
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
      if (lockTimer === undefined) return;
      // Re-arm at most every few seconds; at once while the warning is up.
      if (Date.now() - lastReset > 5000 || document.querySelector('[data-testid="autolock-warn"]')) armAutoLock();
    },
    { passive: true, capture: true },
  );
}

export function lockVault(reason = "") {
  disarmAutoLock();
  stopApprovals();
  keyPullOff();
  void forgetKept();
  forgetDraft();
  const wasOffline = client.isOffline;
  client.lock();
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
}

export async function signOut() {
  disarmAutoLock();
  stopApprovals();
  keyPullOff();
  void forgetKept();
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
  void keepSession().catch(() => {});
}
