// ---------- master password: the rules for a new one, and changing it (ASVS V6.2.2・V6.2.4・V6.2.11・V6.2.12) ----------
// The master password never leaves the device, so the checks run here (packages/core/src/pwpolicy.ts).
// Changing it needs the current one typed again (checked on this device by unwrapping the vault key) and
// a password unlock (not a passkey). The server then signs out every other session and removes the
// remote MCP tokens (apps/server/src/routes/account.ts). Passkeys, the recovery code and the device key keep working.

import { BREACHED_MESSAGE, checkMasterPasswordBreached, masterPasswordMessage, masterPasswordProblem } from "@cap/core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, state } from "./state.ts";
import { keepOfflineCopy } from "./offline.ts";
import { keeper } from "./quick.ts";
import { passwordAgainGate } from "./pwagain.ts";

/**
 * Sign-up, recovery and change (#1467): a new master password must not be one of the common passwords,
 * only context words, or in HIBP. A failed HIBP lookup does not block (offline / Tor).
 */
export async function newMasterPasswordError(pw: string, email: string, btn: HTMLButtonElement): Promise<string> {
  const p = masterPasswordProblem(pw, email);
  if (p) return masterPasswordMessage(p);
  const done = busy(btn, "Checking…");
  try {
    return (await checkMasterPasswordBreached(pw)) === "breached" ? BREACHED_MESSAGE : "";
  } finally {
    done();
  }
}

export function masterPasswordSection(): { el: HTMLElement; load: () => void } {
  const el = h("div", { class: "section", "data-testid": "master-password-section" });
  // `typed`: the master password just entered in the gate below (#5431), so the form does not ask for it twice
  const load = (typed = "") => {
    if (!client.unlockedByPassword) {
      el.replaceChildren(
        passwordAgainGate(
          "mp-password",
          "Lock the vault and unlock it with your master password to change the master password.",
          "Enter your master password to change the master password.",
          (password) => load(password),
        ),
      );
      return;
    }
    const err = errorBox();
    const done = h("p", { class: "notice", role: "status", hidden: true, "data-testid": "master-password-changed" });
    const current = h("input", { type: "password", name: "current-master", autocomplete: "current-password", required: true });
    current.value = typed;
    const next = h("input", { type: "password", name: "new-master", autocomplete: "new-password", required: true });
    const next2 = h("input", { type: "password", name: "new-master2", autocomplete: "new-password", required: true });
    const go = h("button", { type: "submit", class: "primary" }, "Change master password") as HTMLButtonElement;
    const form = h(
      "form",
      {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          done.hidden = true;
          if (next.value !== next2.value) return err.set("The two passwords do not match.");
          if (next.value === current.value) return err.set("The new master password is the same as the current one.");
          const bad = await newMasterPasswordError(next.value, state.email, go);
          if (bad) return err.set(bad);
          const stop = busy(go, "Changing…");
          try {
            if (!(await client.verifyMasterPassword(state.email, current.value))) {
              stop();
              current.value = "";
              current.focus();
              return err.set("Wrong master password.");
            }
            await client.changePassword(next.value);
            current.value = next.value = next2.value = "";
            stop();
            // #5221: the server dropped every device's passcode with the change; this device's goes at once
            // (it said "set" until the next lock failed), and the hint to set a new one is due again
            await keeper.passwordChanged();
            // the offline copy on this device is wrapped with the master password: replace it
            await keepOfflineCopy();
            done.textContent = "Your master password was changed. Your other devices were signed out and your AI agent tokens were removed.";
            done.hidden = false;
          } catch (e2) {
            stop();
            err.set(explain(e2));
          }
        },
      },
      field("Current master password", current),
      field("New master password", next),
      field("Repeat new master password", next2),
      err,
      go,
    );
    el.replaceChildren(
      h(
        "p",
        { class: "muted" },
        "Use at least 12 characters. A common password, the service name or your email, or a password found in a data breach is refused.",
      ),
      h(
        "p",
        { class: "muted" },
        "After the change, every other device is signed out and your AI agent tokens are removed. Passkeys, your recovery code and the device key keep working.",
      ),
      done,
      form,
    );
  };
  return { el, load: () => load() };
}
