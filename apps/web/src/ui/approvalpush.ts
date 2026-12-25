// ---------- #2704 notifications of a computer's approval request on this phone ----------
//
// While the vault is closed, the phone cannot poll for requests (approvals.ts runs only while it is open).
// With this switch on, the browser keeps a Web Push subscription and the server sends a notification when a
// computer asks (POST /api/approvals): only "the computer <name> asks to unlock / copy", encrypted to this
// browser. Opening it brings the vault forward; after the unlock the card shows as before
// (docs/PHONE_APPROVAL.md "Notifications").

import { busy, errorBox, explain, h } from "./dom.ts";
import { client } from "./state.ts";
import { translateTree } from "../i18n/index.ts";

const fromB64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

export const pushSupported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

async function current(): Promise<PushSubscription | null> {
  const reg = await navigator.serviceWorker.getRegistration("/");
  return reg ? reg.pushManager.getSubscription() : null;
}

/** Turns notifications on: asks the browser's permission, subscribes, tells the server. */
export async function pushOn(key: string): Promise<void> {
  const perm = await Notification.requestPermission();
  if (perm !== "granted") throw new Error("Notifications are blocked for this site in the browser's settings.");
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64u(key) });
  const j = sub.toJSON() as { endpoint?: string; keys?: { p256dh?: string; auth?: string } };
  if (!j.endpoint || !j.keys?.p256dh || !j.keys.auth) throw new Error("This browser did not give a push subscription.");
  await client.pushSubscribe({ endpoint: j.endpoint, keys: { p256dh: j.keys.p256dh, auth: j.keys.auth } });
}

export async function pushOff(): Promise<void> {
  const sub = await current();
  if (!sub) return;
  await client.pushUnsubscribe(sub.endpoint);
  await sub.unsubscribe();
}

/** The section on "Signed-in devices": a switch for this browser. Empty when the server sends no notifications. */
export function pushSection(): { el: HTMLElement; load: () => Promise<void> } {
  const status = h("p", { class: "muted", "data-testid": "push-status" });
  const err = errorBox();
  const btn = h("button", { type: "button", class: "ghost full", "data-testid": "push-toggle" }, "Notify me on this device");
  const el = h(
    "section",
    { class: "push-notify", "data-testid": "push-section", hidden: "" },
    h("h3", {}, "Notifications on this device"),
    h("p", { class: "muted" }, "When a computer's AI assistant asks you to confirm an unlock or a copy, this device shows a notification even while the vault is closed. It names only the computer; no item or secret is sent."),
    status,
    err,
    btn,
  );
  let key: string | null = null;
  let on = false;
  const paint = () => {
    status.textContent = on ? "On for this device." : "Off for this device.";
    btn.textContent = on ? "Turn off notifications" : "Notify me on this device";
    translateTree(el);
  };
  btn.addEventListener("click", async () => {
    if (!key) return;
    err.set("");
    const done = busy(btn, on ? "Turning off…" : "Turning on…");
    try {
      if (on) await pushOff();
      else await pushOn(key);
      on = !on;
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
      paint();
    }
  });
  const load = async () => {
    if (!pushSupported() || client.isService) return;
    try {
      key = await client.pushKey();
    } catch {
      key = null; // an older server
    }
    if (!key) return;
    const sub = Notification.permission === "granted" ? await current() : null;
    on = !!sub;
    // saved again (the same endpoint replaces its row): the server may have dropped it after a gone answer
    const j = sub?.toJSON() as { endpoint?: string; keys?: { p256dh?: string; auth?: string } } | undefined;
    if (j?.endpoint && j.keys?.p256dh && j.keys.auth) await client.pushSubscribe({ endpoint: j.endpoint, keys: { p256dh: j.keys.p256dh, auth: j.keys.auth } }).catch(() => {});
    el.hidden = false;
    paint();
  };
  return { el, load };
}
