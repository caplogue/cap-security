// Open sign-up, guarded (v0.28): the Turnstile check on the register form, and
// the banner for an account whose email address is not proven yet.
//
// Turnstile runs in the server's /turnstile page inside a frame, so this page
// loads no third-party script; the frame posts its token here (same origin only).
import { ApiError } from "@cap/core";
import { busy, explain, h } from "./dom.ts";
import { client, state } from "./state.ts";

/** The check box for the register form. `token()` is "" until the check passes; `reset()` asks for a new one. */
export function turnstileBox() {
  let token = "";
  // on its own origin when the server says so (MASVS-PLATFORM-2): Cloudflare's script then runs
  // apart from this page's storage; the frame's message is taken from that origin only
  const from = state.turnstileOrigin || location.origin;
  // fit=1: this vault sets the frame to the height the check posts, so the check may use its compact form
  const src = `${state.turnstileOrigin}/turnstile?fit=1`;
  const frame = h("iframe", {
    src,
    title: "Security check",
    class: "turnstile",
    "data-testid": "turnstile",
    loading: "eager",
    referrerpolicy: "no-referrer",
  });
  // #3372 (H-4): the check takes a moment to come (another origin, Cloudflare's script): say so until the frame speaks
  const waiting = h("p", { class: "muted", role: "status", "data-testid": "turnstile-wait" }, "Loading the security check…");
  const onMsg = (e: MessageEvent) => {
    if (e.origin !== from || e.source !== frame.contentWindow) return;
    const d = e.data as { capTurnstile?: unknown; capTurnstileHeight?: unknown } | null;
    const t = d?.capTurnstile;
    if (typeof t === "string" && t.length <= 2048) token = t;
    // the check is there once it has a height of its own (the empty frame posts a height first) or has passed
    if (token) waiting.hidden = true;
    // the frame's own height (a larger text size, the compact form, a growing challenge): never cut it off
    const ht = d?.capTurnstileHeight;
    if (typeof ht === "number" && Number.isFinite(ht) && ht >= 40 && ht <= 800) {
      frame.style.height = `${Math.ceil(ht)}px`;
      waiting.hidden = true;
    }
  };
  addEventListener("message", onMsg);
  // the listener goes with the form
  const gone = new MutationObserver(() => {
    if (!frame.isConnected) {
      removeEventListener("message", onMsg);
      gone.disconnect();
    }
  });
  queueMicrotask(() => gone.observe(document.body, { childList: true, subtree: true }));
  return {
    node: h("div", { class: "field" }, waiting, frame),
    token: () => token,
    reset: () => {
      token = "";
      waiting.hidden = false;
      frame.src = src;
    },
  };
}

/** After unlock: whether to show the banner (only on servers that check addresses). */
export async function loadEmailStatus(known?: Promise<{ verified: boolean } | null>) {
  state.emailUnverified = false;
  if (!state.emailVerify) return;
  try {
    // #2462: afterUnlock passes the answer it already asked for, alongside the first sync
    const s = (known ? await known : null) ?? (await client.emailStatus());
    state.emailUnverified = !s.verified;
  } catch {
    /* the banner is a reminder; the server enforces the rule */
  }
}

/** The reminder on the item list while the address is not proven. */
export function emailBanner() {
  if (!state.emailUnverified) return null;
  const status = h("p", { role: "status" });
  const again = h(
    "button",
    {
      type: "button",
      class: "link",
      onclick: async () => {
        const done = busy(again, "Sending…");
        try {
          await client.resendEmailLink();
          status.textContent = "Sent. Check your inbox.";
        } catch (e) {
          status.textContent = e instanceof ApiError && e.status === 429 ? "Wait a minute before sending again." : explain(e);
        } finally {
          done();
        }
      },
    },
    "Send the link again",
  );
  const check = h(
    "button",
    {
      type: "button",
      class: "link",
      onclick: async () => {
        // #3372 (H-4): only the server's "verified" takes the reminder away; a check that fails says so and keeps it
        const done = busy(check, "Checking…");
        let verified: boolean | null = null;
        try {
          verified = (await client.emailStatus()).verified === true;
        } catch {
          verified = null;
        }
        done();
        if (verified) {
          state.emailUnverified = false;
          box.remove();
        } else status.textContent = verified === false ? "Not confirmed yet. Open the link in the mail we sent, then press this again." : "Could not check just now. Check your connection and try again.";
      },
    },
    "I have confirmed it",
  );
  const box = h(
    "div",
    { class: "notice", "data-testid": "email-unverified" },
    h("p", {}, h("strong", {}, "Confirm your email address."), " ", h("span", {}, "We mailed a link to"), " ", h("span", { translate: "no" }, state.email)),
    h("p", {}, "Until then you can keep items, but not share, use aliases or change your plan. Accounts that are not confirmed are removed 7 days after sign-up."),
    h("p", {}, again, " · ", check),
    status,
  );
  return box;
}
