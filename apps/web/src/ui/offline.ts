// ---------- offline copy (v0.17; docs/THREAT_MODEL.md C13) ----------

import { appOwner } from "./appgate.ts";
import { KeyOnlyRequired, type OfflineSnapshot, type PendingResult } from "@cap/core";
import { clearSnapshot, loadSnapshot, saveSnapshot } from "../offline.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, state } from "./state.ts";
import { load } from "./autolock.ts";
import { afterUnlock, guarded, refresh } from "./install.ts";
import { timedOpen } from "./timing.ts";
import { header, renderAuth, renderList } from "./screens.ts";
import { copy } from "./pwcheck.ts";

/** A notice for the list after changes made offline were sent (shown once; one sentence per line). */
export const sentNotice = { lines: [] as string[] };

/** When this device keeps an offline copy of the signed-in account, refresh it after every sync. */
export async function keepOfflineCopy() {
  if (client.isOffline) {
    // changes made offline wait in the copy (v0.23): save it after every change
    const copy = client.offlineCopy;
    if (copy) await saveSnapshot(copy).catch(() => {});
    return;
  }
  if (!client.accountId) return;
  try {
    const kept = await loadSnapshot();
    // another account's copy on this device is never read or replaced
    if (!kept || kept.account_id !== client.accountId) return;
    await saveSnapshot(await client.offlineSnapshot(state.email));
  } catch (e) {
    // #1656: key-only mode keeps no copy that the master password opens: the one on this device goes
    if (e instanceof KeyOnlyRequired) await clearSnapshot().catch(() => {});
    // otherwise the next sync tries again; the old copy stays
  }
}

export const savedAt = (s: OfflineSnapshot) => new Date(s.saved_at).toLocaleString();

function sentLines(r: PendingResult, left: number): string[] {
  const parts = [`${r.sent} changes made offline were sent.`];
  if (r.copies.length) parts.push(`${r.copies.length} items had been changed on another device: your version was saved as a second item next to it.`);
  if (r.kept.length) parts.push(`${r.kept.length} items you deleted offline had been changed on another device and were kept.`);
  if (r.dropped) parts.push(`${r.dropped} changes could not be saved (the vault is no longer open to you for editing).`);
  if (left) parts.push(`${left} changes could not be sent yet and stay on this device.`);
  return parts;
}

/**
 * Right after an online unlock, before the first sync (v0.23): sends what was
 * changed in this account's offline copy, then saves the copy at once with only
 * what is still waiting, so nothing is ever sent twice.
 */
export async function sendWaiting(): Promise<void> {
  if (client.isOffline || !client.accountId) return;
  const kept = await loadSnapshot().catch(() => null);
  if (!kept || kept.account_id !== client.accountId || !kept.pending?.length) return;
  let r: PendingResult | undefined;
  try {
    r = await client.sendPending(kept);
  } catch (e) {
    r = (e as { pendingResult?: PendingResult }).pendingResult;
  }
  const { pending: _sent, ...rest } = kept;
  const left = client.waiting;
  await saveSnapshot(left.length ? { ...rest, pending: left } : rest).catch(() => {});
  sentNotice.lines = r ? sentLines(r, left.length) : [`${left.length} changes could not be sent yet and stay on this device.`];
}

const waitingText = (n: number) => (n === 1 ? "1 change made offline has not been sent yet." : `${n} changes made offline have not been sent yet.`);

/** Opening the offline copy with the master password: no network; changes wait in the copy (v0.23). */
export async function renderOffline(notice = "") {
  const snap = await loadSnapshot();
  if (!snap) return renderAuth("signin", notice);
  const err = errorBox();
  const pwIn = h("input", { type: "password", name: "offline-password", autocomplete: "current-password", required: true, autofocus: true });
  const submit = h("button", { type: "submit", class: "primary" }, "Open offline copy");
  const del = h("button", { type: "button", class: "danger full" }, "Delete the offline copy");
  del.addEventListener("click", async () => {
    const n = snap.pending?.length ?? 0;
    if (!confirm(n ? `${waitingText(n)} Delete the offline copy anyway? Those changes are lost.` : "Delete the offline copy from this device? The vault on the server is not touched.")) return;
    await clearSnapshot().catch(() => {});
    renderAuth("signin", "The offline copy was deleted from this device.");
  });
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderAuth("signin") }, "Sign in online")),
    h(
      "form",
      {
        class: "card",
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const done = busy(submit, "Opening…");
          try {
            await appOwner();
            await timedOpen("offline", () => client.unlockOffline(snap, pwIn.value));
            pwIn.value = "";
            state.email = snap.email;
            await afterUnlock();
            renderList();
          } catch (e2) {
            done();
            err.set(explain(e2));
          }
        },
      },
      h("h1", { "data-testid": "offline" }, "Offline copy"),
      notice ? h("p", { class: "notice" }, notice) : null,
      h("p", { class: "muted" }, `${snap.email} · saved ${savedAt(snap)}`),
      h("p", { class: "muted" }, "Opens with your master password on this device, without the internet. Changes you make are kept on this device and sent the next time you sign in online."),
      snap.pending?.length ? h("p", { class: "notice", "data-testid": "offline-waiting" }, waitingText(snap.pending.length)) : null,
      field("Master password", pwIn),
      err,
      submit,
      del,
    ),
  );
}

/** Security screen: turn the offline copy on or off for this device. */
export function offlineSection(): { el: HTMLElement; load: () => Promise<void> } {
  const stateLine = h("p", { "data-testid": "offline-state" });
  const waitLine = h("p", { class: "notice", "data-testid": "offline-waiting-state", hidden: true });
  const err = errorBox();
  const btn = h("button", { type: "button", class: "ghost" });
  const showState = async () => {
    const kept = await loadSnapshot();
    const mine = !!kept && kept.account_id === client.accountId;
    stateLine.textContent = mine
      ? `On. Saved ${savedAt(kept!)}; refreshed every time the vault syncs.`
      : kept
        ? `Off for this account (this device keeps another account's copy: ${kept.email}).`
        : "Off.";
    const n = mine ? (kept!.pending?.length ?? 0) : 0;
    waitLine.hidden = !n;
    waitLine.textContent = n ? waitingText(n) : "";
    btn.textContent = mine ? "Turn off and delete the copy" : "Keep an offline copy on this device";
    btn.dataset.on = mine ? "1" : "";
  };
  btn.addEventListener("click", async () => {
    err.set("");
    const on = btn.dataset.on === "1";
    if (on) {
      const k = await loadSnapshot();
      const n = k?.pending?.length ?? 0;
      if (!confirm(n ? `${waitingText(n)} Delete the offline copy anyway? Those changes are lost.` : "Delete the offline copy from this device?")) return;
      await clearSnapshot().catch(() => {});
      return showState();
    }
    const kept = await loadSnapshot();
    if (kept && kept.account_id !== client.accountId && !confirm(`This device keeps an offline copy for ${kept.email}. Replace it with this account's?`)) return;
    const done = busy(btn, "Saving…");
    try {
      // a full sync first, so the copy holds every item
      if ((await guarded(() => load(true).then(() => true))) !== true) return;
      await saveSnapshot(await client.offlineSnapshot(state.email));
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
      await showState();
    }
  });
  const el = h(
    "div",
    { class: "section" },
    h("h2", {}, "Offline copy on this device"),
    h(
      "p",
      { class: "muted" },
      "Keeps the vault on this device, still encrypted, so you can open it, read it and change it without the internet (for example on a phone added to the home screen). Changes are sent the next time you sign in online; if the item was changed elsewhere meanwhile, both versions are kept. It opens only with your master password, not a passkey. Do not turn it on for a shared computer.",
    ),
    stateLine,
    waitLine,
    err,
    btn,
  );
  return { el, load: showState };
}
