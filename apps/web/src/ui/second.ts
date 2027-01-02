// ---------- the second step: authenticator app (TOTP) and backup codes ----------
// - codeStep: during sign-in, when the account takes a code (app or backup code), or has a key this
//   browser cannot use. Shows what the account has: touch the key, type the app's code, or a backup code.
// - approveByCode: the same code box on the approve page (/#approve=<id>) for the CLI and the extension.
// - secondStepPage: Security › Second step. Everything at a glance (keys, app, backup codes left),
//   setting the app up (secret + link for the app, then its first code), removing it, new backup
//   codes. All of these ask for the master password again, except confirming the app's first code.

import { ApiError, type SecondFactorHandler, type SecondKind } from "@cap/core";
import { passkeysAvailable, touchSecurityKey } from "../webauthn.ts";
import { appKey } from "../appkey.ts";
import { inApp } from "../inapp.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, state } from "./state.ts";
import { keeper } from "./quick.ts";
import { guarded } from "./install.ts";
import { header, renderAuth } from "./screens.ts";
import { securityKeysSection } from "./seckeys.ts";
import { loginDevicesSection } from "./logindevices.ts";
import { worldIdBox, worldIdError, worldIdSection } from "./worldid.ts";

type Step = Parameters<SecondFactorHandler>[0];
type Answer = Awaited<ReturnType<SecondFactorHandler>>;

export function codeError(e: unknown): string {
  if (e instanceof ApiError && e.message.endsWith("wrong number")) return WRONG_NUMBER;
  if (e instanceof Error && e.message === PICK_NUMBER) return PICK_NUMBER;
  if (e instanceof ApiError && e.status === 401) return "That code is not right. Try the newest code from the app.";
  if (e instanceof ApiError && e.status === 429) return "Too many attempts. Wait 15 minutes and try again.";
  if (e instanceof ApiError && e.message.endsWith("challenge expired")) return "This sign-in has expired. Start signing in again.";
  if (e instanceof ApiError && e.message.endsWith("wrong code")) return "That code is not right. Check the time on your phone and try the newest code.";
  if (e instanceof ApiError && e.message.endsWith("setup expired")) return "Setting up took too long. Start again.";
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  return explain(e);
}

/** The approve page (audit T-29): the owner did not pick the number, or picked another one. */
export const PICK_NUMBER = "Pick the number shown where you are signing in.";
export const WRONG_NUMBER = "That is not the number shown where you are signing in. If you did not start this sign-in, close this page.";

/** A form with one code box. kind switches between the app's 6 digits and a backup code. */
function codeForm(kinds: SecondKind[], submitCode: (kind: "totp" | "backup", code: string) => Promise<void>) {
  const err = errorBox();
  let kind: "totp" | "backup" = kinds.includes("totp") ? "totp" : "backup";
  const input = h("input", { type: "text", name: "second-code", autocomplete: "one-time-code", inputmode: "numeric", maxlength: "6", spellcheck: "false", translate: "no" });
  const label = h("span", {});
  const go = h("button", { type: "submit", class: "primary" }, "Continue");
  const swap = h("button", { type: "button", class: "ghost" });
  const set = (k: "totp" | "backup") => {
    kind = k;
    input.value = "";
    input.setAttribute("inputmode", k === "totp" ? "numeric" : "text");
    input.setAttribute("maxlength", k === "totp" ? "6" : "11");
    input.setAttribute("autocomplete", k === "totp" ? "one-time-code" : "off");
    label.textContent = k === "totp" ? "6-digit code from your authenticator app" : "Backup code";
    swap.textContent = k === "totp" ? "Use a backup code" : "Use the authenticator app";
    swap.hidden = !(kinds.includes("totp") && kinds.includes("backup"));
  };
  set(kind);
  swap.addEventListener("click", () => {
    set(kind === "totp" ? "backup" : "totp");
    err.set("");
    input.focus();
  });
  const form = h(
    "form",
    {
      "data-testid": "second-code",
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        const v = input.value.trim();
        if (!v) return err.set(kind === "totp" ? "Enter the 6-digit code." : "Enter a backup code.");
        const done = busy(go, "Checking…");
        try {
          await submitCode(kind, v);
        } catch (e2) {
          done();
          input.value = "";
          err.set(codeError(e2));
          input.focus();
        }
      },
    },
    h("label", { class: "field" }, label, h("div", { class: "row" }, input)),
    err,
    go,
    swap,
  );
  return { form, input };
}

/**
 * Sign-in: the account asks for a second step that is not just "touch the key in this browser".
 * Resolves with the session once one of them passed; Cancel goes back to the sign-in screen.
 */
export function codeStep(step: Step, elsewhere: SecondFactorHandler, failed = ""): Promise<Answer> {
  return new Promise<Answer>((resolve, reject) => {
    const hasKey = step.kinds.includes("security_key");
    const codes = step.kinds.filter((k): k is "totp" | "backup" => k === "totp" || k === "backup");
    const keyErr = errorBox();
    if (failed) keyErr.set(failed);
    // #4514: after a try that failed or was cancelled the button only says "Try again"
    const key = hasKey && passkeysAvailable() ? h("button", { type: "button", class: "primary full", "data-testid": "second-key" }, failed ? "Try again" : "Touch my security key") : null;
    const askKey = async () => {
      if (!key || key.disabled) return;
      keyErr.set("");
      const done = busy(key, "Waiting for security key…");
      try {
        resolve(await step.finish(await touchSecurityKey(step.options)));
      } catch (e) {
        done();
        key.textContent = "Try again";
        // #4514: this button is the security key's: its own words, not the passkey's
        keyErr.set(e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError") ? "The security key request was cancelled or timed out." : codeError(e));
      }
    };
    key?.addEventListener("click", () => void askKey());
    // World ID (#568): World App's proof instead of touching the key
    const widErr = errorBox();
    const widBox = h("div", {});
    const widStop = new AbortController();
    const wid = step.kinds.includes("world_id") ? h("button", { type: "button", class: "ghost full", "data-testid": "use-world-id" }, "Use World ID") : null;
    wid?.addEventListener("click", async () => {
      widErr.set("");
      const done = busy(wid, "Waiting for World App…");
      try {
        const w = await worldIdBox(await step.worldIdRequest(), widStop.signal);
        widBox.replaceChildren(w.el);
        resolve(await step.finishWorldId(await w.result));
      } catch (e) {
        done();
        widBox.replaceChildren();
        widErr.set(worldIdError(e));
      }
    });
    const other = hasKey ? h("button", { type: "button", class: "ghost full" }, "Approve from another device") : null;
    other?.addEventListener("click", () => elsewhere(step).then(resolve, reject));
    const cf = codes.length
      ? codeForm(codes, async (kind, code) => {
          resolve(await step.finishCode(kind, code));
        })
      : null;
    const cancel = h("button", { type: "button", class: "ghost full" }, "Cancel");
    cancel.addEventListener("click", () => {
      widStop.abort();
      renderAuth("signin");
      reject(new Error("cancelled"));
    });
    show(
      header(),
      h(
        "section",
        { class: "card", "data-testid": "second-step" },
        h("h1", {}, "Second step"),
        h("p", {}, "Your master password was right. Your account also asks for a second step."),
        key,
        key ? keyErr : null,
        wid,
        widBox,
        wid ? widErr : null,
        other,
        cf && hasKey ? h("p", { class: "muted" }, "Or:") : null,
        cf?.form ?? null,
        cancel,
      ),
    );
    if (!key) cf?.input.focus();
    // #4514: in the Android app the key is listened for as soon as this screen is there (the app's own window
    // says "hold the key to the back of the phone, or plug it in"); nobody has to find a button first. The
    // other ways stay below, and the button comes back as "Try again" only after a try that did not pass.
    // A browser keeps the button here: its sheet would cover the code field of someone who came for the code.
    else if (!failed && inApp() === "android" && appKey()) void askKey();
  });
}

/** The approve page (/#approve=<id>): approve with a code instead of the key. */
export function approveByCode(kinds: SecondKind[], approve: (kind: "totp" | "backup", code: string) => Promise<void>): HTMLElement | null {
  const codes = kinds.filter((k): k is "totp" | "backup" => k === "totp" || k === "backup");
  return codes.length ? codeForm(codes, approve).form : null;
}

function codesBox(codes: string[]): HTMLElement {
  const text = codes.join("\n");
  const copy = h("button", { type: "button", class: "ghost" }, "Copy");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      copy.textContent = "Copied";
    } catch {
      /* the codes are on screen */
    }
  });
  return h(
    "div",
    { class: "section", "data-testid": "backup-codes" },
    h("p", { class: "notice" }, "Your backup codes. Write them down or keep them somewhere safe now: they are shown only this once. Each works once, in place of the authenticator app or a security key."),
    h("pre", { class: "codes", translate: "no" }, text),
    copy,
  );
}

/**
 * REQUIRE_SECOND_FACTOR (ASVS V6.3.3): the master password was right, but this server asks every sign-in for a
 * second step and the account has none. The session can only set one up (the vault stays closed); once it is
 * on, the owner signs in again through it. kinds without "totp" (REQUIRE_SECOND_FACTOR=hardware): a key only.
 */
export function renderEnroll(kinds: ("security_key" | "totp")[]) {
  const page = secondStepPage({ app: kinds.includes("totp"), enroll: true });
  const again = h("button", { type: "button", class: "ghost full", "data-testid": "enroll-again" }, "Sign in again");
  again.addEventListener("click", async () => {
    try {
      // #5221: a sign-out never leaves a kept session or the server's half of a passcode behind
      await keeper.forget(true);
      await client.logout();
    } catch {
      client.token = null;
    }
    renderAuth("signin");
  });
  show(
    header(),
    h(
      "section",
      { class: "card", "data-testid": "enroll-second" },
      h("h1", {}, "Set up a second step"),
      h(
        "p",
        {},
        kinds.includes("totp")
          ? "This server asks every sign-in for a second step: a security key or a code from an authenticator app. Your account has none yet, so the vault stays closed until you add one."
          : "This server asks every sign-in for a security key (a passkey or a FIDO key you touch). Your account has none yet, so the vault stays closed until you add one.",
      ),
      h("p", { class: "muted" }, "When it is on, sign in again: the sign-in then asks for it. You can also sign in with a passkey."),
      page.el,
      again,
    ),
  );
  void page.load();
}

/** opts.app false: no authenticator app (REQUIRE_SECOND_FACTOR=hardware). opts.enroll: the enroll-only screen (no "Off" line, no backup codes until a step is on). */
export function secondStepPage(opts: { app?: boolean; enroll?: boolean } = {}): { el: HTMLElement; load(): Promise<void> } {
  const keys = securityKeysSection();
  const phones = loginDevicesSection(); // #5584
  const world = worldIdSection();
  const err = errorBox();
  const status = h("ul", { class: "facts", "data-testid": "second-status" });
  const app = h("div", { class: "section", "data-testid": "totp-section" });
  const backup = h("div", { class: "section" });
  const shown = h("div", {});
  const master = h("input", { type: "password", name: "second-master", autocomplete: "current-password" });

  const needMaster = () => {
    if (master.value) return true;
    err.set("Enter your master password first.");
    master.focus();
    return false;
  };

  const load = async () => {
    await keys.load();
    if (!opts.enroll) await phones.load();
    await world.load();
    const s = await guarded(() => client.secondFactors());
    if (!s) return;
    status.replaceChildren(
      ...(s.security_keys || s.totp
        ? [
            h("li", {}, `Security keys: ${s.security_keys}`),
            h("li", {}, s.totp ? "Authenticator app: on" : "Authenticator app: off"),
            h("li", {}, `Backup codes left: ${s.backup_codes}`),
          ]
        : opts.enroll
          ? [h("li", {}, "Not set up yet.")]
          : [h("li", {}, "Off. Signing in needs only the master password.")]),
    );
    // the authenticator app
    if (s.totp) {
      const off = h("button", { type: "button", class: "danger" }, "Turn off the authenticator app");
      off.addEventListener("click", async () => {
        err.set("");
        if (!needMaster()) return;
        if (!confirm("Turn off the authenticator app? Signing in will no longer ask for its code.")) return;
        const done = busy(off, "Turning off…"); // #3375 (H-9): something shows at once
        try {
          await client.removeTotp(state.email, master.value);
          master.value = "";
          shown.replaceChildren();
          await load();
        } catch (e) {
          done();
          err.set(codeError(e));
        }
      });
      app.replaceChildren(
        h("h2", {}, "Authenticator app"),
        h("p", {}, s.totp_at ? `On since ${new Date(s.totp_at).toLocaleDateString()}` : "Authenticator app: on"),
        off,
      );
    } else {
      const start = h("button", { type: "button", class: "primary" }, "Set up an authenticator app");
      start.addEventListener("click", async () => {
        err.set("");
        if (!needMaster()) return;
        const done = busy(start, "Preparing…");
        try {
          const setup = await client.setupTotp(state.email, master.value);
          master.value = "";
          done();
          const cf = codeForm(["totp"], async (_k, code) => {
            const codes = await client.enableTotp(code);
            shown.replaceChildren(codesBox(codes));
            await load();
          });
          app.replaceChildren(
            h("h2", {}, "Authenticator app"),
            h("p", {}, "1. Add this key to an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis …). On a phone, the link opens the app."),
            h("p", { class: "secret", translate: "no", "data-testid": "totp-secret" }, setup.secret.replace(/(.{4})/g, "$1 ").trim()),
            h("p", {}, h("a", { href: setup.otpauth, rel: "noopener" }, "Open in the authenticator app")),
            h("p", {}, "2. Enter the 6-digit code the app shows. The app is turned on, and you get 10 backup codes."),
            cf.form,
          );
          cf.input.focus();
        } catch (e) {
          done();
          err.set(codeError(e));
        }
      });
      app.replaceChildren(
        h("h2", {}, "Authenticator app"),
        h("p", { class: "muted" }, "A 6-digit code from an app on your phone as the second step, in place of a security key or next to it."),
        start,
      );
    }
    // backup codes
    const renew = h("button", { type: "button", class: "ghost" }, "New backup codes");
    renew.addEventListener("click", async () => {
      err.set("");
      if (!needMaster()) return;
      if (!confirm("Make 10 new backup codes? The old ones stop working.")) return;
      const done = busy(renew, "Making new codes…"); // #3375 (H-9)
      try {
        const codes = await client.newBackupCodes(state.email, master.value);
        master.value = "";
        shown.replaceChildren(codesBox(codes));
        await load();
      } catch (e) {
        done();
        err.set(codeError(e));
      }
    });
    backup.hidden = !!opts.enroll && !s.security_keys && !s.totp;
    backup.replaceChildren(
      h("h2", {}, "Backup codes"),
      h("p", { class: "muted" }, "Use one when your phone or security key is out of reach. Each code works once."),
      h("p", {}, `Backup codes left: ${s.backup_codes}`),
      s.security_keys || s.totp ? renew : h("p", { class: "muted" }, "Turn on a security key or the authenticator app first."),
    );
  };

  const el = h(
    "div",
    {},
    h("div", { class: "section" }, status, field("Master password", master), h("p", { class: "muted" }, "Asked again to turn a second step on or off and for new backup codes."), err),
    shown,
    opts.app === false ? null : app,
    backup,
    keys.el,
    phones.el,
    world.el,
  );
  return { el, load };
}
