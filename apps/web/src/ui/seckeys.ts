// ---------- security keys: the second step of a master-password sign-in ----------
// - webSecondFactor: the web vault touches the key itself during sign-in
// - renderApprove: /#approve=<id>, opened from the link the CLI or the
//   extension shows. It asks first whether the owner started this sign-in,
//   says roughly where from (place, network, browser and OS), and asks for the
//   number the starting device shows among three (audit T-29), so a request the
//   owner did not start, or was talked into approving, fails.
// - securityKeysSection: add and remove keys on the Security screen. Both ask
//   for the master password again.

import { ApiError, CapClient, type SecondFactorHandler, type SecurityKeyInfo } from "@cap/core";
import { createSecurityKey, passkeysAvailable, touchSecurityKey } from "../webauthn.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { header, renderAuth } from "./screens.ts";
import { approveByCode, codeStep, PICK_NUMBER, WRONG_NUMBER } from "./second.ts";
import { qrSvg } from "./qr.ts";
import { worldIdBox, worldIdError } from "./worldid.ts";

/**
 * The web vault's second step: the browser asks for the key right away. A browser without WebAuthn
 * (Tor Browser turns it off) shows the approve link instead: the owner opens it on a device where the
 * key works, touches it there, and this page finishes by itself (the same way as the CLI).
 */
export const webSecondFactor: SecondFactorHandler = async (step) => {
  // only a key and this browser can use it: ask for it right away (as before the authenticator app)
  if (step.kinds.length === 1 && step.kinds[0] === "security_key") {
    if (!passkeysAvailable()) return approveElsewhere(step);
    try {
      return await step.finish(await touchSecurityKey(step.options));
    } catch (e) {
      // #4514: the key did not work here (an iPad has no NFC, a phone may not show the key's screen): stay in this
      // sign-in and offer to try again or to approve it where the key works, instead of the sign-in form
      if (e instanceof ApiError && e.message.endsWith("challenge expired")) throw e;
      return codeStep(step, approveElsewhere, keyError(e));
    }
  }
  return codeStep(step, approveElsewhere);
};

const approveElsewhere: SecondFactorHandler = (step) => {
  const stop = new AbortController();
  const link = h("input", { type: "text", readonly: "", value: step.approveUrl, "aria-label": "Approve link", translate: "no", onfocus: (e: Event) => (e.target as HTMLInputElement).select() });
  const copy = h("button", { type: "button", class: "ghost" }, "Copy link");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(step.approveUrl);
      copy.textContent = "Copied";
    } catch {
      link.select();
    }
  });
  const cancel = h("button", { type: "button", class: "ghost full" }, "Cancel");
  cancel.addEventListener("click", () => {
    stop.abort();
    renderAuth("signin");
  });
  show(
    header(),
    h(
      "section",
      { class: "card", "data-testid": "approve-elsewhere" },
      h("h1", {}, "Approve on another device"),
      passkeysAvailable() ? null : h("p", {}, "Your account asks for its security key, and this browser cannot use one (Tor Browser turns security keys off)."),
      h("p", {}, "Open this link on a phone or computer where your security key works, and touch the key there. This page then finishes signing in by itself."),
      h("div", { class: "qr-box", "data-testid": "approve-qr" }, qrSvg(step.approveUrl, 200, "QR code")),
      field("Approve link", link, copy),
      matchBox(step.match),
      h("p", { class: "muted", "aria-live": "polite" }, "Waiting for approval…"),
      cancel,
    ),
  );
  return step.poll(stop.signal);
};

/** The number the device that started the sign-in shows: the owner picks it on the approve page. */
export function matchBox(match: number | null): HTMLElement | null {
  if (match === null) return null;
  return h(
    "div",
    { class: "match", "data-testid": "approve-match" },
    h("span", {}, "On the approve page, pick this number:"),
    h("strong", { translate: "no" }, String(match)),
  );
}

function keyError(e: unknown): string {
  if (e instanceof ApiError && e.message.endsWith("wrong number")) return WRONG_NUMBER;
  if (e instanceof Error && e.message === PICK_NUMBER) return PICK_NUMBER;
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  if (e instanceof ApiError && e.message.endsWith("turn world id off before removing the last security key")) return "World ID is on: turn it off before removing your last security key.";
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
          onclick: async (ev: Event) => {
            err.set("");
            if (!master.value) return err.set("Enter your master password to remove a key.");
            if (!confirm("Remove this security key? It will no longer be asked for when signing in.")) return;
            const done = busy(ev.currentTarget as HTMLButtonElement, "Removing…"); // #3375 (H-9)
            try {
              await guarded(() => client.removeSecurityKey(k.id, state.email, master.value));
              master.value = "";
              await load();
            } catch (e) {
              done();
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
  const back = h("button", { type: "button", class: "full", onclick: () => location.assign("/") }, "Open the vault");
  // #3375 (H-9): say it is loading at once, and tell "no connection" apart from "expired"
  show(header(), h("section", { class: "card", "data-testid": "approve-loading" }, h("h1", {}, "Approve sign-in"), h("p", { class: "muted", role: "status" }, "Loading…")));
  try {
    info = await api.pendingSignIn(id);
  } catch (e) {
    if (!(e instanceof ApiError)) {
      const again = h("button", { type: "button", class: "primary full", "data-testid": "approve-retry", onclick: () => void renderApprove(id) }, "Try again");
      return show(
        header(),
        h("section", { class: "card" }, h("h1", {}, "Approve sign-in"), h("p", { class: "notice", "data-testid": "approve-offline" }, "Cannot reach the server. Check your connection and try again."), again, back),
      );
    }
    info = undefined;
  }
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
  const p = info;
  const kinds = p.kinds ?? ["security_key"];
  // the number the starting device shows, picked among three (audit T-29)
  const choices = p.choices ?? [];
  let picked: number | null = null;
  const numbers = choices.length
    ? h(
        "fieldset",
        { class: "match-pick", "data-testid": "approve-numbers" },
        h("legend", {}, "Which number does the device you are signing in on show?"),
        ...choices.map((n) => {
          const r = h("input", { type: "radio", name: "approve-number", value: String(n) });
          r.addEventListener("change", () => {
            picked = n;
            err.set("");
          });
          return h("label", { class: "check" }, r, h("span", { translate: "no" }, String(n)));
        }),
      )
    : null;
  const needPick = () => {
    if (choices.length && picked === null) throw new Error(PICK_NUMBER);
    return picked ?? 0;
  };
  const approved = () =>
    show(
      header(),
      h(
        "section",
        { class: "card" },
        h("h1", {}, "Sign-in approved"),
        h("p", {}, "Go back to where you started signing in (the command line, the browser extension or the other browser): it finishes by itself."),
        back,
      ),
    );
  const go = kinds.includes("security_key") ? h("button", { type: "button", class: "primary", disabled: !passkeysAvailable() }, "Touch my security key") : null;
  go?.addEventListener("click", async () => {
    err.set("");
    if (choices.length && picked === null) return err.set(PICK_NUMBER);
    const done = busy(go, "Waiting for security key…");
    try {
      const credential = await touchSecurityKey(p.options ?? {});
      await api.approveSignIn(id, credential, needPick());
      approved();
    } catch (e) {
      done();
      err.set(keyError(e));
    }
  });
  // World ID (#568): World App's proof instead of the key
  const widBox = h("div", {});
  const wid = kinds.includes("world_id") ? h("button", { type: "button", class: "ghost full", "data-testid": "approve-world-id" }, "Use World ID") : null;
  wid?.addEventListener("click", async () => {
    err.set("");
    if (choices.length && picked === null) return err.set(PICK_NUMBER);
    const done = busy(wid, "Waiting for World App…");
    try {
      const w = await worldIdBox(await api.loginWorldIdRequest(id), new AbortController().signal);
      widBox.replaceChildren(w.el);
      await api.approveSignInWorldId(id, await w.result, needPick());
      approved();
    } catch (e) {
      done();
      widBox.replaceChildren();
      err.set(e instanceof ApiError && e.message.endsWith("wrong number") ? WRONG_NUMBER : worldIdError(e));
    }
  });
  const byCode = approveByCode(kinds, async (kind, code) => {
    await api.approveSignInCode(id, kind, code, needPick());
    approved();
  });
  show(
    header(),
    h(
      "section",
      { class: "card" },
      h("h1", {}, "Approve sign-in"),
      h(
        "div",
        { class: "notice ask", role: "alert", "data-testid": "approve-ask" },
        h("p", {}, h("strong", {}, "Did you start this sign-in yourself?")),
        h("p", {}, "If someone asked you by phone or message to press approve, do not. CAP SECURITY never asks you to approve a sign-in for someone else."),
      ),
      h("p", {}, go ? "Someone entered your master password and is waiting for your security key. Approve only if it is you." : "Someone entered your master password and is waiting for the second step. Approve only if it is you."),
      h(
        "dl",
        { class: "facts" },
        h("dt", {}, "Device"),
        h("dd", { translate: "no", "data-testid": "approve-device" }, p.ua || "unknown"),
        h("dt", {}, "Place"),
        h("dd", { translate: "no", "data-testid": "approve-place" }, p.place || "unknown"),
        h("dt", {}, "Network"),
        h("dd", { translate: "no", "data-testid": "approve-network" }, p.ip || "unknown"),
        h("dt", {}, "Started"),
        h("dd", {}, new Date(p.created_at).toLocaleString()),
      ),
      h("p", { class: "muted" }, "If this was not you, close this page and change your master password."),
      numbers,
      go && !passkeysAvailable() ? h("p", { class: "notice" }, "This browser cannot use security keys.") : null,
      err,
      go,
      wid,
      widBox,
      byCode && go ? h("p", { class: "muted" }, "Or:") : null,
      byCode,
    ),
  );
}
