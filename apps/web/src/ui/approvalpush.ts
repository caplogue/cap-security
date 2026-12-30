// ---------- #2704 notifications of a computer's approval request on this phone ----------
//
// While the vault is closed, the phone cannot poll for requests (approvals.ts runs only while it is open).
// With this switch on, the browser keeps a Web Push subscription and the server sends a notification when a
// computer asks (POST /api/approvals): only "the computer <name> asks to unlock / copy", encrypted to this
// browser. In the Android app the same switch goes through the app (FCM, #3646 below). Opening it brings the vault forward; after the unlock the card shows as before
// (docs/PHONE_APPROVAL.md "Notifications").

import { busy, errorBox, explain, h } from "./dom.ts";
import { client } from "./state.ts";
import { translateTree } from "../i18n/index.ts";

const fromB64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

export const pushSupported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

// ---------- #3646: in the Android app (its WebView has no Web Push) ----------
// window.CAPPush (PushBridge.java, the vault's origin, top frame only) gives this install's FCM token and the app's
// own P-256 key and auth secret; the server encrypts the same payload to them and FCM carries only the ciphertext.
// The app makes the notification itself (CapMessagingService.java), with the same text as sw.js.
type AppSub = { token: string; keys: { p256dh: string; auth: string } };
type AppAnswer = { on?: boolean; sub?: AppSub; error?: string };
type Bridge = { postMessage(m: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };
const appBridge = () => {
  const b = (window as unknown as { CAPPush?: Bridge }).CAPPush;
  return b && typeof b.postMessage === "function" ? b : null;
};
let appWaiting: ((a: AppAnswer) => void) | null = null;
let appListening = false;
/** One question at a time: "state" (is it on, and its subscription), "on" (asks Android's permission), "off". */
function askApp(op: "state" | "on" | "off"): Promise<AppAnswer> {
  const b = appBridge();
  if (!b) return Promise.resolve({ error: "no app" });
  if (!appListening) {
    appListening = true;
    b.addEventListener("message", (e) => {
      const w = appWaiting;
      appWaiting = null;
      let a: AppAnswer = { error: "bad answer" };
      try {
        a = JSON.parse(String(e.data)) as AppAnswer;
      } catch {
        /* keeps the error */
      }
      w?.(a);
    });
  }
  return new Promise((resolve) => {
    appWaiting?.({ error: "replaced" });
    appWaiting = resolve;
    b.postMessage(JSON.stringify({ op }));
  });
}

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
  // #5134 Chrome on Android replaces a notification its on-device model finds suspicious; no wording is safe for
  // every computer name (docs/PHONE_APPROVAL.md), so the way through is said here. Shown in a browser on Android only.
  const warnHelp = h("p", { class: "muted", "data-testid": "push-warn-help", hidden: "" }, "If Chrome on Android shows a warning about a suspicious notification in place of ours, choose \"Show notification\", then \"Always allow\". Chrome judges the words of every site's notification on the phone, and a computer's name can set it off.");
  const el = h(
    "section",
    { class: "push-notify", "data-testid": "push-section", hidden: "" },
    h("h3", {}, "Notifications on this device"),
    h("p", { class: "muted" }, "When a computer's AI assistant asks you to confirm an unlock or a copy, this device shows a notification even while the vault is closed. It names only the computer; no item or secret is sent."),
    status,
    err,
    btn,
    warnHelp,
  );
  let key: string | null = null;
  let on = false;
  const paint = () => {
    status.textContent = on ? "On for this device." : "Off for this device.";
    btn.textContent = on ? "Turn off notifications" : "Notify me on this device";
    translateTree(el);
  };
  let inApp = false;
  btn.addEventListener("click", async () => {
    if (!key && !inApp) return;
    err.set("");
    const done = busy(btn, on ? "Turning off…" : "Turning on…");
    try {
      if (inApp) {
        if (on) {
          const a = await askApp("off");
          if (a.sub) await client.pushAppUnsubscribe(a.sub.token);
          if (a.error) throw new Error(a.error);
        } else {
          const a = await askApp("on");
          if (a.error === "denied") throw new Error("Notifications are turned off for CAP SECURITY in Android's settings.");
          if (a.error || !a.sub) throw new Error("This phone did not give a notification token. Try again in a moment.");
          await client.pushAppSubscribe(a.sub);
        }
      } else if (on) await pushOff();
      else await pushOn(key!);
      on = !on;
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
      paint();
    }
  });
  const load = async () => {
    if (client.isService) return;
    if (appBridge()) {
      // the app: shown only when the server sends to the app and this build of the app can receive
      const serverOn = await client.pushAppOn().catch(() => false);
      if (!serverOn) return;
      const a = await askApp("state");
      if (a.error === "unavailable") return; // a build without Firebase
      inApp = true;
      on = !!a.on && !!a.sub;
      // saved again (the same token replaces its row): the token may have changed or the server dropped it
      if (on && a.sub) await client.pushAppSubscribe(a.sub).catch(() => {});
      el.hidden = false;
      paint();
      return;
    }
    if (!pushSupported()) return;
    try {
      key = await client.pushKey();
    } catch {
      key = null; // an older server
    }
    if (!key) return;
    warnHelp.hidden = !/Android/.test(navigator.userAgent);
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
