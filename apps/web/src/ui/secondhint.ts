// ---------- #5699: a nudge for people with no second step and no passkey (CISA Secure by Design goal 1) ----------
// Shown above the item list once the server says the account has neither (GET /api/second-factor: no security key,
// no authenticator app, no passkey). "Not now" hides it on this device for 30 days; it never blocks anything.
// Offline, an enroll-only session or an older server that does not count passkeys: nothing is shown.
import { h } from "./dom.ts";
import { client, state } from "./state.ts";
import { renderSecurity } from "./security.ts";

const KEY = "cap.secondHint.";
const QUIET_MS = 30 * 24 * 3600 * 1000;

const quietUntil = (): number => {
  try {
    return Number(localStorage.getItem(KEY + state.email) || 0);
  } catch {
    return 0;
  }
};
const quiet = (): void => {
  try {
    localStorage.setItem(KEY + state.email, String(Date.now() + QUIET_MS));
  } catch {
    /* private mode: shown again next time */
  }
};

/** An empty slot that fills itself when the account has no second step. */
export function secondStepHint(): HTMLElement | null {
  if (client.isOffline || !state.email || quietUntil() > Date.now()) return null;
  const slot = h("div", { "data-testid": "second-hint-slot" });
  void client
    .secondFactors()
    .then((s) => {
      if (s.passkeys === undefined || s.security_keys > 0 || s.totp || s.passkeys > 0) return;
      const box = h(
        "div",
        { class: "notice", role: "status", "data-testid": "second-hint" },
        h("p", {}, "Your account opens with the master password alone. Add a second step (a security key or an authenticator app) or a passkey, so a stolen password is not enough to get in."),
        h(
          "div",
          { class: "row end" },
          h("button", { type: "button", class: "ghost", "data-testid": "second-hint-later", onclick: () => (quiet(), box.remove()) }, "Not now"),
          h("button", { type: "button", class: "primary", "data-testid": "second-hint-set", onclick: () => void renderSecurity("keys") }, "Add a second step"),
        ),
      );
      slot.append(box);
    })
    .catch(() => {});
  return slot;
}
