// ---------- security keys: the second step of a master-password sign-in ----------
// - webSecondFactor: the web vault touches the key itself during sign-in
// - renderApprove: /#approve=<id>, opened from the link the CLI or the
//   extension shows. It says which device and address is signing in, so a
//   request the owner did not start can be refused (just close the page).
// - securityKeysSection: add and remove keys on the Security screen. Both ask
//   for the master password again.

import { ApiError, CapClient, type SecondFactorHandler, type SecurityKeyInfo } from "@cap/core";
import { createSecurityKey, passkeysAvailable, touchSecurityKey } from "../webauthn.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { header } from "./screens.ts";

/** The web vault's second step: the browser asks for the key right away. */
export const webSecondFactor: SecondFactorHandler = async (step) => {
  if (!passkeysAvailable()) throw new Error("This account asks for its security key, and this browser cannot use one.");
  const credential = await touchSecurityKey(step.options);
  return step.finish(credential);
};

function keyError(e: unknown): string {
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  if (e instanceof ApiError && e.status === 409) return "This security key is already registered.";
  if (e instanceof ApiError && e.message.endsWith("too many security keys")) return "You can register up to 10 security keys.";
  if (e instanceof ApiError && e.message.endsWith("verification failed")) return "The security key could not be verified. Try again.";
  if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) return "The security key request was cancelled or timed out.";
  if (e instanceof DOMException && e.name === "InvalidStateError") return "This security key is already registered.";
  return explain(e);
}

export function securityKeysSection(): { el: HTMLElement; load(): Promise<void> } {
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "security-keys" });
  const name = h("input", { type: "text", name: "key-name", autocomplete: "off", maxlength: "60", placeholder: "e.g. YubiKey" });
  const master = h("input", { type: "password", name: "key-master", autocomplete: "current-password" });
  const add = h("button", { type: "submit", class: "primary", disabled: !passkeysAvailable() }, "Add a security key");

  const load = async () => {
    const keys = await guarded(() => client.securityKeys());
    if (!keys) return;
    list.replaceChildren(...keys.map(row));
    if (!keys.length) list.append(h("li", { class: "muted pk" }, "No security keys yet. Signing in needs only the master password."));
  };
  const row = (k: SecurityKeyInfo) =>
    h(
      "li",
      { class: "pk" },
      h(
        "span",
        { class: "dev" },
        h("strong", { translate: "no" }, k.name),
        h("span", { class: "sub" }, k.last_used_at ? `last used ${new Date(k.last_used_at).toLocaleString()}` : `added ${new Date(k.created_at).toLocaleString()}`),
      ),
      h(
        "button",
        {
          type: "button",
          class: "danger",
          onclick: async () => {
            err.set("");
            if (!master.value) return err.set("Enter your master password to remove a key.");
            if (!confirm("Remove this security key? It will no longer be asked for when signing in.")) return;
            try {
              await guarded(() => client.removeSecurityKey(k.id, state.email, master.value));
              master.value = "";
              await load();
            } catch (e) {
              err.set(keyError(e));
            }
          },
        },
        "Remove",
      ),
    );

  const form = h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        const label = name.value.trim() || "Security key";
        if (!master.value) return err.set("Enter your master password to add a key.");
        const done = busy(add, "Waiting for security key…");
        try {
          const opts = await guarded(() => client.securityKeyOptions(state.email, master.value));
          if (!opts) return done();
          const credential = await createSecurityKey(opts.options);
          await guarded(() => client.addSecurityKey(opts.challengeId, credential, label));
          master.value = "";
          name.value = "";
          done();
          await load();
        } catch (e2) {
          done();
          err.set(keyError(e2));
        }
      },
    },
    field("Key name", name),
    field("Master password", master),
    add,
  );

  const el = h(
    "div",
    { class: "section" },
    h("h2", {}, "Security keys (second step)"),
    h(
      "p",
      { class: "muted" },
      "With a security key registered, signing in with the master password also asks you to touch the key. Signing in with a passkey does not. If you lose every key, the recovery code removes them.",
    ),
    passkeysAvailable() ? null : h("p", { class: "notice" }, "This browser cannot use security keys."),
    list,
    form,
    err,
  );
  return { el, load };
}

/** /#approve=<id>: finish a sign-in started by the command line or the browser extension. */
export async function renderApprove(id: string) {
  history.replaceState(null, "", location.pathname);
  const err = errorBox();
  // its own client: approving does not touch a session of this browser
  const api = new CapClient(location.origin);
  let info: Awaited<ReturnType<CapClient["pendingSignIn"]>> | undefined;
  try {
    info = await api.pendingSignIn(id);
  } catch {
    info = undefined;
  }
  const back = h("button", { type: "button", class: "full", onclick: () => location.assign("/") }, "Open the vault");
  if (!info) {
    return show(
      header(),
      h(
        "section",
        { class: "card" },
        h("h1", {}, "Approve sign-in"),
        h("p", { class: "notice" }, "This sign-in request has expired or was already used. Start signing in again."),
        back,
      ),
    );
  }
  const go = h("button", { type: "button", class: "primary", disabled: !passkeysAvailable() }, "Touch my security key");
  const p = info;
  go.addEventListener("click", async () => {
    err.set("");
    const done = busy(go, "Waiting for security key…");
    try {
      const credential = await touchSecurityKey(p.options);
      await api.approveSignIn(id, credential);
      show(
        header(),
        h(
          "section",
          { class: "card" },
          h("h1", {}, "Sign-in approved"),
          h("p", {}, "Go back to the command line or the browser extension: it finishes signing in by itself."),
          back,
        ),
      );
    } catch (e) {
      done();
      err.set(keyError(e));
    }
  });
  show(
    header(),
    h(
      "section",
      { class: "card" },
      h("h1", {}, "Approve sign-in"),
      h("p", {}, "Someone entered your master password and is waiting for your security key. Approve only if it is you."),
      h(
        "dl",
        { class: "facts" },
        h("dt", {}, "Device"),
        h("dd", { translate: "no" }, p.ua || "unknown"),
        h("dt", {}, "IP address"),
        h("dd", { translate: "no" }, p.ip || "unknown"),
        h("dt", {}, "Started"),
        h("dd", {}, new Date(p.created_at).toLocaleString()),
      ),
      h("p", { class: "muted" }, "If this was not you, close this page and change your master password."),
      passkeysAvailable() ? null : h("p", { class: "notice" }, "This browser cannot use security keys."),
      err,
      go,
    ),
  );
}
