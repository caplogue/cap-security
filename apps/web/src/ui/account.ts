// ---------- deleting the account (Security screen) ----------
// The server removes everything it keeps for the account in one step. The
// master password is asked again (also after a passkey unlock) and the email
// must be typed. Refused while the account is the only owner of a shared vault
// others use, or has a purchased domain still running.

import { keeper, tellTabs } from "./quick.ts";
import { ApiError } from "@cap/core";
import { clearSnapshot, loadSnapshot } from "../offline.ts";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, items, rememberedEmail, trash, state } from "./state.ts";
import { disarmAutoLock, emergencyVaults, lockVault } from "./autolock.ts";
import { renderAuth } from "./screens.ts";
import { copy } from "./pwcheck.ts";
import { edition } from "../edition.ts";

export function deleteAccountSection(): HTMLElement {
  const err = errorBox();
  const master = h("input", { type: "password", name: "delete-master", autocomplete: "current-password", required: true });
  // Must be typed by hand: not type=email, so browsers and password managers do not fill it in.
  const typed = h("input", {
    type: "text", name: "delete-confirm", inputmode: "email", autocomplete: "off", autocapitalize: "off", required: true, spellcheck: "false",
    "data-1p-ignore": "", "data-lpignore": "true", "data-bwignore": "", "data-form-type": "other",
  });
  const go = h("button", { type: "submit", class: "danger" }, "Delete my account");
  // One more step on the page itself (#3910): the first button only opens this question;
  // nothing is sent until "Yes, delete everything" is pressed. "Cancel" puts the form back.
  const yes = h("button", { type: "submit", class: "danger", "data-testid": "delete-yes" }, "Yes, delete everything");
  const kept = edition.deleteNote?.() ?? null;
  const ask = h(
    "div",
    { class: "notice", role: "alertdialog", "aria-labelledby": "delete-ask-title", "data-testid": "delete-ask", hidden: true },
    h("p", { id: "delete-ask-title" }, h("strong", {}, "Really delete all of your data?")),
    h("p", { class: "muted" }, "Every item, file and setting of this account is removed from the server at once. This cannot be undone."),
    kept ? h("p", { class: "muted", "data-testid": "delete-kept" }, kept) : "",
    h(
      "div",
      { class: "row" },
      yes,
      h("button", { type: "button", "data-testid": "delete-cancel", onclick: () => asking(false) }, "Cancel"),
    ),
  );
  const asking = (on: boolean) => {
    ask.hidden = !on;
    go.hidden = on;
    master.readOnly = on;
    typed.readOnly = on;
    if (on) yes.focus();
  };
  const form = h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        if (typed.value.trim().toLowerCase() !== state.email.trim().toLowerCase()) {
          asking(false);
          return err.set(`Type ${state.email} to confirm.`);
        }
        if (ask.hidden) return asking(true);
        asking(false);
        const stop = busy(go, "Deleting…");
        try {
          await client.deleteAccount(state.email, master.value, typed.value.trim());
        } catch (e2) {
          stop();
          master.value = "";
          if (e2 instanceof ApiError && e2.status === 403) return err.set("Wrong master password.");
          if (e2 instanceof ApiError && e2.status === 409) {
            const vaults = Array.isArray(e2.body.shared_vaults) ? e2.body.shared_vaults.length : 0;
            const domains = Array.isArray(e2.body.domains) ? (e2.body.domains as string[]) : [];
            return err.set(
              [
                vaults ? `You are the only owner of ${vaults} shared ${vaults === 1 ? "vault" : "vaults"} that other people use. Make one of them an owner (Sharing), or remove them, first.` : "",
                domains.length ? `Your purchased ${domains.length === 1 ? "domain" : "domains"} ${domains.join(", ")} ${domains.length === 1 ? "is" : "are"} still running. Contact the operator to move ${domains.length === 1 ? "it" : "them"} first.` : "",
              ].filter(Boolean).join(" "),
            );
          }
          if (e2 instanceof ApiError && e2.status === 401) {
            client.token = null;
            return lockVault("Your session ended. Sign in again.");
          }
          return err.set(explain(e2));
        }
        // the account is gone: forget it on this device too
        const snap = await loadSnapshot();
        if (snap && snap.email.trim().toLowerCase() === state.email.trim().toLowerCase()) await clearSnapshot().catch(() => {});
        disarmAutoLock();
        // #5169: nothing of the account stays on this device (the server dropped its sessions and passcodes)
        await keeper.forget();
        tellTabs("out");
        items.clear();
        trash.clear();
        emergencyVaults.clear();
        state.cursors = {};
        state.query = "";
        state.email = "";
        rememberedEmail.forget();
        renderAuth("signin", "Your account and everything in it were deleted.");
      },
    },
    field("Master password", master),
    field(`Type ${state.email} to confirm`, typed),
    err,
    go,
    ask,
  );
  return h(
    "div",
    { class: "section", "data-testid": "delete-account" },
    h("h2", {}, "Delete account"),
    h(
      "p",
      { class: "muted" },
      "Removes every item, attachment, email alias, passkey, signed-in device, AI token and emergency contact of this account from the server, and the shared vaults only you use. Shared vaults other people use stay with them (items you added stay there). Export first if you want a copy. This cannot be undone.",
    ),
    form,
  );
}
