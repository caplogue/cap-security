// #5585: "Allow screen recording" on this device (the iOS app only).
// The app hides the vault behind a black cover while the screen is recorded, mirrored or shared. To record the
// steps for Apple's review the owner turns this on, on that one device: then a recording shows the vault. It starts
// off, the app keeps it on the device itself (window.webkit.messageHandlers.capCapture, App/Sources/CaptureBridge.swift),
// so a sign-out or a new account does not reset it. The cover while switching apps is not changed by it.
// Shown only when the app answers (a browser, the Android app and the desktop apps do not show it).
import { busy, errorBox, explain, h } from "./dom.ts";
import { translateTree } from "../i18n/index.ts";

type Answer = { ok?: boolean; on?: boolean; error?: string };
type Bridge = { postMessage(m: unknown): Promise<unknown> };
const bridge = (): Bridge | null => {
  const b = (window as unknown as { webkit?: { messageHandlers?: { capCapture?: Bridge } } }).webkit?.messageHandlers?.capCapture;
  return b && typeof b.postMessage === "function" ? b : null;
};
const ask = async (m: unknown): Promise<Answer> => {
  const b = bridge();
  if (!b) return { ok: false, error: "unavailable" };
  const a = (await Promise.resolve(b.postMessage(m)).catch(() => null)) as Answer | null;
  return a && typeof a === "object" ? a : { ok: false, error: "no answer" };
};

export function captureSection(): { el: HTMLElement; load: () => Promise<void> } {
  const status = h("p", { "data-testid": "capture-status" });
  const err = errorBox();
  const btn = h("button", { type: "button", class: "ghost full", "data-testid": "capture-toggle" }, "Allow screen recording");
  const warn = h(
    "p",
    { class: "notice", "data-testid": "capture-warning", hidden: "" },
    "On: screen recordings, screenshots of a recording, mirroring and screen sharing from this device show your passwords and other items. Turn it off when you have finished recording.",
  );
  const el = h(
    "section",
    { "data-testid": "capture-section", hidden: "" },
    h("h2", {}, "Screen recording"),
    h(
      "p",
      { class: "muted" },
      "While the screen is recorded or shared, the app hides the vault behind a black cover. Allow screen recording only to record the vault yourself, such as the steps for a review. This setting is for this device only and stays when you sign out. The vault is still hidden in the app switcher.",
    ),
    status,
    warn,
    err,
    btn,
  );
  let on = false;
  const paint = () => {
    status.textContent = on ? "On for this device: a screen recording shows the vault." : "Off for this device: a screen recording shows a black screen.";
    btn.textContent = on ? "Stop showing the vault in recordings" : "Allow screen recording";
    warn.hidden = !on;
    translateTree(el);
  };
  btn.addEventListener("click", async () => {
    err.set("");
    if (!on && !confirm("Screen recordings from this device will show your passwords and other items. Allow screen recording on this device?")) return;
    const done = busy(btn, on ? "Turning off…" : "Turning on…");
    try {
      const a = await ask({ op: "set", on: !on });
      if (!a.ok || typeof a.on !== "boolean") throw new Error("The app did not save the setting. Try again.");
      on = a.on;
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
      paint();
    }
  });
  const load = async () => {
    if (!bridge()) return;
    const a = await ask({ op: "state" });
    if (!a.ok || typeof a.on !== "boolean") return;
    on = a.on;
    el.hidden = false;
    paint();
  };
  return { el, load };
}
