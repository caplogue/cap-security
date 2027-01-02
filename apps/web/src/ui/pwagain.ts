// ---------- the master password, once more, on the page that needs it (#5431) ----------
// A vault that stayed open over a reload (keeper.ts) holds no key made from the master password, and neither
// does one opened with a passkey. The pages that change the master password or the device key need that key.
// Before: they said "lock the vault and unlock it with your master password" (lock, type, come back: 3 steps).
// Now: one password field on the page itself; a right password gives the client the key
// (CapClient.passwordAgain, checked on this device) and the page goes on where it is.
// An account that opens only with a security key has no master password to type: it keeps the old line.

import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, state } from "./state.ts";

/**
 * What a page shows instead of its form while the client has no key from the master password.
 * `keyOnlyText`: the line for an account that opens only with a security key. `prompt`: the line above the
 * field. `done(password)`: the password was right; the page draws its form (and may put the password in it,
 * so it is not typed twice).
 */
export function passwordAgainGate(name: string, keyOnlyText: string, prompt: string, done: (password: string) => void): HTMLElement {
  if (state.keyOnly) return h("p", { class: "muted" }, keyOnlyText);
  const err = errorBox();
  const pw = h("input", { type: "password", name, autocomplete: "current-password", required: true }) as HTMLInputElement;
  const go = h("button", { type: "submit", class: "primary" }, "Continue") as HTMLButtonElement;
  return h(
    "form",
    {
      "data-testid": `${name}-again`,
      onsubmit: async (e: Event) => {
        e.preventDefault();
        if (!pw.value || go.disabled) return;
        err.set("");
        const typed = pw.value;
        const stop = busy(go, "Checking…");
        try {
          if (await client.passwordAgain(state.email, typed)) return done(typed);
          stop();
          pw.value = "";
          pw.focus();
          err.set("Wrong master password.");
        } catch (e2) {
          stop();
          pw.value = "";
          err.set(explain(e2));
        }
      },
    },
    h("p", { class: "muted" }, prompt),
    field("Master password", pw),
    err,
    go,
  );
}
