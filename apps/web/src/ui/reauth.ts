// ---------- asking for the master password again (ASVS V8.2.4, #1483) ----------
// The server answers a sensitive call (members, emergency access, alias destination, service account) with
// 403 "reauth required" when it comes from another country or browser than the sign-in. The client
// (packages/core CapClient.reauthPrompt) then asks here and sends the call again with the password's auth key.

import { client, state } from "./state.ts";
import { field, h } from "./dom.ts";

// #3374 (点検 H-5): the dialog stays open until the password is known to be right. It is checked on
// this device first (client.verifyMasterPassword: nothing derived from it is sent), so a wrong one says
// so in the dialog instead of the dialog closing and the action failing with a bare 403. A right one
// leaves a line on the page ("confirmed") for a few seconds so the outcome can be seen.
function askPassword(): Promise<string | null> {
  return new Promise((resolve) => {
    let answer: string | null = null;
    const pw = h("input", { type: "password", autocomplete: "current-password", required: true, "data-testid": "reauth-password" }) as HTMLInputElement;
    const said = h("p", { role: "status", class: "muted", "data-testid": "reauth-status", "aria-live": "polite" });
    const go = h("button", { type: "submit", class: "primary", "data-testid": "reauth-submit" }, "Continue") as HTMLButtonElement;
    const tell = (text: string, bad = false) => {
      said.textContent = text;
      said.className = bad ? "error" : "muted";
    };
    const dlg = h("dialog", { class: "card", "data-testid": "reauth" },
      h("form", {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          if (!pw.value || go.disabled) return;
          const typed = pw.value;
          go.disabled = true;
          tell("Checking…");
          let right: boolean | null = null;
          try {
            right = await client.verifyMasterPassword(state.email!, typed);
          } catch {
            right = null;
          }
          go.disabled = false;
          if (right === false) {
            pw.value = "";
            pw.focus();
            return tell("That is not the master password. Enter it again.", true);
          }
          if (right === null) return tell("Could not check just now. Check the connection and try again.", true);
          answer = typed;
          pw.value = "";
          dlg.close();
        },
      },
        h("h2", {}, "Confirm it is you"),
        h("p", {}, "You are signed in from a different place or browser than before. Enter your master password to continue."),
        field("Master password", pw),
        said,
        h("div", { class: "row end" },
          h("button", { type: "button", class: "ghost", onclick: () => dlg.close() }, "Cancel"),
          go,
        ),
      ),
    ) as HTMLDialogElement;
    dlg.addEventListener("close", () => {
      dlg.remove();
      if (answer) confirmedLine();
      resolve(answer);
    });
    document.body.append(dlg);
    dlg.showModal();
    pw.focus();
  });
}

/** A line at the top of the page for a few seconds after a right password (the action then goes on). */
function confirmedLine() {
  document.querySelector('[data-testid="reauth-done"]')?.remove();
  const line = h("p", { role: "status", class: "notice toast", "data-testid": "reauth-done" }, "Confirmed. Continuing with what you asked.");
  document.body.append(line);
  setTimeout(() => line.remove(), 8000);
}

export function installReauth() {
  client.reauthPrompt = async () => {
    if (!state.email) return null;
    const password = await askPassword();
    return password ? { email: state.email, password } : null;
  };
}
