// ---------- asking for the master password again (ASVS V8.2.4, #1483) ----------
// The server answers a sensitive call (members, emergency access, alias destination, service account) with
// 403 "reauth required" when it comes from another country or browser than the sign-in. The client
// (packages/core CapClient.reauthPrompt) then asks here and sends the call again with the password's auth key.

import { client, state } from "./state.ts";
import { field, h } from "./dom.ts";

function askPassword(): Promise<string | null> {
  return new Promise((resolve) => {
    let answer: string | null = null;
    const pw = h("input", { type: "password", autocomplete: "current-password", required: true, "data-testid": "reauth-password" }) as HTMLInputElement;
    const dlg = h("dialog", { class: "card", "data-testid": "reauth" },
      h("form", {
        onsubmit: (e: Event) => {
          e.preventDefault();
          if (!pw.value) return;
          answer = pw.value;
          pw.value = "";
          dlg.close();
        },
      },
        h("h2", {}, "Confirm it is you"),
        h("p", {}, "You are signed in from a different place or browser than before. Enter your master password to continue."),
        field("Master password", pw),
        h("div", { class: "row end" },
          h("button", { type: "button", class: "ghost", onclick: () => dlg.close() }, "Cancel"),
          h("button", { type: "submit", class: "primary", "data-testid": "reauth-submit" }, "Continue"),
        ),
      ),
    ) as HTMLDialogElement;
    dlg.addEventListener("close", () => {
      dlg.remove();
      resolve(answer);
    });
    document.body.append(dlg);
    dlg.showModal();
    pw.focus();
  });
}

export function installReauth() {
  client.reauthPrompt = async () => {
    if (!state.email) return null;
    const password = await askPassword();
    return password ? { email: state.email, password } : null;
  };
}
