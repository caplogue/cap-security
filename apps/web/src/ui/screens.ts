// ---------- screens ----------

import { appOwner } from "./appgate.ts";
import { ApiError, PASSCODE, DeviceKeyRequired, KeyOnlyRequired, SecondFactorSetupRequired, ITEM_KINDS, folderNames, folderOf, hasPasskey, hasTotp, type ItemBody, itemKey, itemKind, itemSummary, type VaultItem } from "@cap/core";
import { MIN_MASTER_PASSWORD } from "../config.ts";
import { newMasterPasswordError } from "./masterpw.ts";
import { loadSnapshot } from "../offline.ts";
import { createPasskey, passkeysAvailable } from "../webauthn.ts";
import { serverIsKnown, serverKnown } from "./health.ts";
import { busy, type Child, download, errorBox, explain, field, h, show, subLine } from "./dom.ts";
import { t } from "../i18n/index.ts";
import { copySecret } from "./clip.ts";
import { client, items, linkInvite, loginDevice, planOnce, rememberedCan, setCan, state } from "./state.ts";
import { armAutoLock, disarmAutoLock, load, lockVault, signOut, unreadable } from "./autolock.ts";
import { offlineSection, renderOffline, savedAt, sentNotice } from "./offline.ts";
import { afterUnlock, guarded, passkeySignIn, refresh } from "./install.ts";
import { copy, renderAudit } from "./pwcheck.ts";
import { renderEdit } from "./attachments.ts";
import { renderSharing, vaultLabel, vaultOf } from "./vaults.ts";
import { renderAliases } from "./aliases.ts";
import { edition } from "../edition.ts";
import { exportSection } from "./transfer.ts";
import { deleteAccountSection } from "./account.ts";
import { emergencySection, mcpSection } from "./mcp.ts";
import { securityKeysSection, webSecondFactor } from "./seckeys.ts";
import { renderEnroll } from "./second.ts";
import { deviceKeySection } from "./devicekey.ts";
import { emailBanner, turnstileBox } from "./emailcheck.ts";
import { trashLink } from "./trash.ts";
import { renderSupport } from "./support.ts";
import { renderTrash } from "./trash.ts";
import { ICON, navOn, plainNext, redrawNav, refreshBand, setupShell } from "./shell.ts";
import { renderSecurity, isSecurityPage, isAccountPage, pagePath, SECURITY_PAGES, DATA_PAGES, ACCOUNT_PAGES } from "./security.ts";
import { renderThread } from "./support.ts";
import { at, openCurrent, replaceAt, route, whenReady } from "./router.ts";
import { renderDiagnostics } from "./diagnostics.ts";
import { dropTiming, timedOpen } from "./timing.ts";
import { keeper } from "./quick.ts";
import { passcodeError, passcodeHint, passcodeInput } from "./passcode.ts";
import { secondStepHint } from "./secondhint.ts";

export function header(...actions: Child[]): HTMLElement {
  return h("header", { class: "bar" }, h("strong", { class: "brand", translate: "no" }, state.appName), h("div", { class: "actions" }, ...actions));
}

/** Company sign-in (OpenID Connect): leaves for the identity provider, comes back to main.ts with #sso=… */
function ssoButton(primary: boolean) {
  return h(
    "button",
    { type: "button", class: primary ? "primary full" : "ghost full", "data-testid": "sso", onclick: () => location.assign(client.ssoStartUrl("web")) },
    "Sign in with your company account",
  );
}

/** A code for the command line or the browser extension (#sso-code=…). */
export function renderSsoCode(code: string) {
  show(
    header(),
    h(
      "div",
      { class: "card" },
      h("h1", {}, "Your sign-in code"),
      h("p", { class: "muted" }, "Paste this code where you started signing in. It works once, for 10 minutes."),
      h("code", { class: "recovery", "data-testid": "sso-code", translate: "no" }, code),
      h("button", { type: "button", class: "primary full", onclick: (e: Event) => void copy(code, e.currentTarget as HTMLButtonElement) }, "Copy"),
      h("p", { class: "switch" }, h("button", { type: "button", class: "link", onclick: () => renderAuth("signin") }, "Use this browser instead")),
    ),
  );
}

/** #3349: the sign-in / sign-up screen on show, so it can be drawn anew when the server's settings come in. */
let authView: { mode: "signin" | "register"; notice: string; node: HTMLElement } | null = null;
/** Whether the sign-in / sign-up screen is what the page shows now. */
export const authShown = (): boolean => !!authView?.node.isConnected;
/**
 * #3349: draws the sign-in / sign-up screen again with the server's settings as they are now (the first
 * screen is drawn before /api/health answers). What was typed, and where the cursor is, stays.
 * false: another screen is on show, nothing was done.
 */
export function refreshAuth(): boolean {
  const v = authView;
  if (!v?.node.isConnected) return false;
  const fields = [...v.node.querySelectorAll<HTMLInputElement>("input[name]")];
  const typed = fields.map((i) => ({ name: i.name, value: i.value, checked: i.checked, box: i.type === "checkbox" }));
  const active = document.activeElement;
  const focus = active instanceof HTMLInputElement && v.node.contains(active) ? { name: active.name, start: active.selectionStart, end: active.selectionEnd } : null;
  renderAuth(v.mode, v.notice);
  const node = authView?.node;
  if (!node) return true;
  for (const t of typed) {
    const i = node.querySelector<HTMLInputElement>(`input[name="${CSS.escape(t.name)}"]`);
    if (!i) continue;
    if (t.box) i.checked = t.checked;
    else if (t.value) i.value = t.value;
  }
  // wipe the copies of the passwords held in the old fields
  for (const i of fields) if (i.type === "password") i.value = "";
  if (focus) {
    const i = node.querySelector<HTMLInputElement>(`input[name="${CSS.escape(focus.name)}"]`);
    if (i) {
      i.focus();
      try {
        if (focus.start !== null && focus.end !== null) i.setSelectionRange(focus.start, focus.end);
      } catch {}
    }
  }
  return true;
}

export function renderAuth(mode: "signin" | "register", notice = "") {
  // Without a ticket from the company's identity provider there is nothing else to offer.
  if (state.sso.required && !state.ssoTicket) {
    const card = h(
      "div",
      { class: "card" },
      h("h1", {}, "Unlock your vault"),
      notice ? h("p", { class: "notice" }, notice) : null,
      h("p", { class: "muted" }, "This server signs you in through your company. Your master password still unlocks the vault and never leaves this device."),
      ssoButton(true),
    );
    authView = { mode, notice, node: card };
    show(header(), card);
    return;
  }
  const err = errorBox();
  const emailIn = h("input", { type: "email", name: "email", autocomplete: "username", required: true, value: state.email, autofocus: !state.email });
  const pwIn = h("input", {
    type: "password",
    name: "password",
    autocomplete: mode === "register" ? "new-password" : "current-password",
    required: true,
    autofocus: !!state.email,
  });
  const pw2In = h("input", { type: "password", name: "password2", autocomplete: "new-password", required: true });
  // audit T-12: a new vault gets a device key by default (off = the master password alone, as before)
  const dkOn = h("input", { type: "checkbox", name: "register-device-key", checked: true });
  const dkOnField =
    mode === "register" && client.deviceKeys
      ? h(
          "div",
          { "data-testid": "register-device-key" },
          h("label", { class: "check" }, dkOn, h("span", {}, "Keep a second key on this device (recommended)")),
          h(
            "p",
            { class: "muted" },
            "Then a copy of the server's data is useless for guessing your master password. A new device asks for this key once; it is in the emergency kit you save next.",
          ),
        )
      : null;
  const dkIn = h("input", { type: "text", name: "device-key", autocomplete: "off", spellcheck: false });
  const dkField = field("Device key", dkIn);
  dkField.hidden = true;
  const inviteIn = h("input", { type: "text", name: "invite", autocomplete: "off", spellcheck: false, required: true, value: linkInvite });
  // open sign-up also takes an operator's invite from the link, in place of the security check
  const needInvite = mode === "register" && (state.signup === "invite" || (state.signup === "open" && !!linkInvite));
  const ticket = state.ssoTicket;
  const submit = h("button", { type: "submit", class: "primary" }, mode === "register" ? "Create account" : "Sign in");
  // shown once we know this device keeps an offline copy
  const offlineLink = h("p", { class: "switch", hidden: true }, h("button", { type: "button", class: "link", onclick: () => void renderOffline() }, "Open the offline copy"));
  if (mode === "signin") void loadSnapshot().then((s) => (offlineLink.hidden = !s));

  // open sign-up on a server with Turnstile asks for the check
  const check = mode === "register" && state.signup === "open" && state.turnstile && !needInvite ? turnstileBox() : null;
  // 監査 T-08 (#1547): with the email check an unconfirmed account cannot sign in; its link can be sent again from here
  const unconfirmedHint = h(
    "p",
    { class: "muted", hidden: true, "data-testid": "signin-unconfirmed" },
    "If you have just created the account, open the link in the confirmation email first, then sign in.",
  );
  const resendStatus = h("p", { role: "status", "data-testid": "signin-resend-status" });
  const resendBtn = h(
    "button",
    {
      type: "button",
      class: "link",
      "data-testid": "signin-resend",
      onclick: async () => {
        err.set("");
        resendStatus.textContent = "";
        const em = emailIn.value.trim().toLowerCase();
        if (!em) return err.set("Enter your email first.");
        const done = busy(resendBtn, "Sending…");
        try {
          await client.resendEmailLinkTo(em);
          resendStatus.textContent = "If this address has an account that is not confirmed yet, a new link is on its way. It can be sent once a minute.";
        } catch (e) {
          err.set(explain(e));
        } finally {
          done();
        }
      },
    },
    "Send the confirmation link again",
  );
  const resendLink = mode === "signin" && state.emailVerify ? h("p", { class: "switch" }, resendBtn, resendStatus) : null;
  const pwField = field("Master password", pwIn);
  const keyBtn =
    mode === "signin" && passkeysAvailable() && !state.sso.required
      ? h(
          "button",
          {
            type: "button",
            class: "ghost full",
            "data-testid": "signin-passkey",
            onclick: async (e: Event) => {
              err.set("");
              const em = emailIn.value.trim().toLowerCase();
              if (!em) return err.set("Enter your email first.");
              const btn = e.currentTarget as HTMLButtonElement;
              const done = busy(btn, "Waiting for passkey…");
              // #3349: the screen was drawn before the server answered: nothing is sent before its answer is in
              if ((await serverKnown()).waited && !btn.isConnected) return;
              try {
                await passkeySignIn(em);
              } catch (e2) {
                done();
                err.set(explain(e2));
              }
            },
          },
          passkeyLabel("signin"),
        )
      : null;
  const forgotBtn = h("button", { type: "button", class: "link", "data-testid": "signin-forgot", onclick: () => renderRecover(emailIn.value) }, "Forgot your master password?");
  /** #1657: the account opens only with a security key: no password field, the key's button, the recovery code small below */
  const keyOnlyMode = () => {
    state.keyOnly = true;
    pwIn.value = "";
    pwIn.required = false;
    pwField.hidden = true;
    submit.hidden = true;
    if (keyBtn) {
      keyBtn.className = "primary full";
      keyBtn.textContent = "Open with a security key";
    }
    forgotBtn.textContent = "Lost every key? Use the recovery code";
  };
  const form: HTMLElement = h(
    "form",
    {
      class: "card",
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        // #3349: the screen was drawn before the server answered (/api/health). Pressed before the answer: wait for it,
        // this once. If the screen was drawn anew meanwhile (other settings), what was typed is there: send that one.
        if (!serverIsKnown()) {
          const waitDone = busy(submit, mode === "register" ? "Creating…" : "Unlocking…");
          await serverKnown();
          waitDone();
          if (!form.isConnected) {
            const now = authView;
            if (now?.node.isConnected && now.mode === mode && now.node instanceof HTMLFormElement) now.node.requestSubmit();
            return;
          }
        }
        const em = emailIn.value.trim().toLowerCase();
        const pw = pwIn.value;
        if (mode === "register") {
          if (pw.length < MIN_MASTER_PASSWORD) return err.set(`Use at least ${MIN_MASTER_PASSWORD} characters.`);
          if (pw !== pw2In.value) return err.set("The two passwords do not match.");
          const bad = await newMasterPasswordError(pw, em, submit);
          if (bad) return err.set(bad);
        }
        if (check && !check.token()) return err.set("Complete the security check first.");
        const done = busy(submit, mode === "register" ? "Creating…" : "Unlocking…");
        try {
          await appOwner();
          let recovery = "";
          let mailed = false;
          let newDeviceKey = "";
          let enroll: SecondFactorSetupRequired["kinds"] | null = null;
          if (mode === "register")
            try {
              const reg = await client.register(em, pw, undefined, needInvite ? inviteIn.value.trim() : undefined, ticket || undefined, check?.token(), {
                deviceKey: !!dkOnField && dkOn.checked,
              });
              recovery = reg.recoveryCode;
              newDeviceKey = reg.deviceKey ?? "";
              mailed = reg.emailCheck === "sent";
            } finally {
              // a check is good once: a refused sign-up needs a new one
              check?.reset();
            }
          state.email = em;
          // EMAIL_VERIFY servers answer a taken address like a new one (監査 T-08): the screens that follow
          // must be the same too, so no sign-in here (it would fail only for a taken address).
          if (mailed) {
            pwIn.value = "";
            pw2In.value = "";
            renderRecovery(recovery, false, true, newDeviceKey);
            return;
          }
          if (!dkField.hidden && dkIn.value.trim()) await client.rememberDeviceKey(em, dkIn.value);
          try {
            await timedOpen("signin", () => client.login(em, pw, { secondFactor: webSecondFactor, ssoTicket: ticket || undefined, device: loginDevice() }));
            state.ssoTicket = "";
            pwIn.value = "";
            pw2In.value = "";
            await afterUnlock();
          } catch (e2) {
            // The account exists now and its recovery code is shown only once: show it even if signing in failed.
            if (!recovery) throw e2;
            // REQUIRE_SECOND_FACTOR: after the recovery code, set up the second step
            if (e2 instanceof SecondFactorSetupRequired) enroll = e2.kinds;
          }
          if (recovery) renderRecovery(recovery, false, false, newDeviceKey, enroll);
          else resume();
        } catch (e2) {
          done();
          // ASVS V6.3.3: the server asks for a second step and the account has none yet
          if (e2 instanceof SecondFactorSetupRequired) {
            pwIn.value = "";
            pw2In.value = "";
            return renderEnroll(e2.kinds);
          }
          if (e2 instanceof DeviceKeyRequired) {
            dkField.hidden = false;
            dkIn.focus();
          }
          if (e2 instanceof KeyOnlyRequired && mode === "signin") keyOnlyMode();
          err.set(explain(e2));
          // 監査 T-08 (#1547): an address not yet confirmed gets the wrong password's answer, so say both
          unconfirmedHint.hidden = !(mode === "signin" && state.emailVerify && e2 instanceof ApiError && e2.status === 401);
        }
      },
    },
    h("h1", {}, mode === "register" ? "Create your vault" : "Unlock your vault"),
    notice ? h("p", { class: "notice" }, notice) : null,
    field("Email", emailIn),
    pwField,
    // #3372 (H-2): the rules before sending, not after (the same line as on the change screen, masterpw.ts)
    mode === "register" ? h("p", { class: "pwrules", "data-testid": "pw-rules" }, "Use at least 12 characters. A common password, the service name or your email, or a password found in a data breach is refused.") : null,
    mode === "register" ? field("Repeat master password", pw2In) : null,
    dkOnField,
    mode === "signin" ? dkField : null,
    needInvite ? field("Invite code", inviteIn) : null,
    check ? check.node : null,
    mode === "register"
      ? h("p", { class: "muted" }, "Your master password never leaves this device. Nobody, including the server owner, can reset it.")
      : null,
    err,
    unconfirmedHint,
    submit,
    state.sso.on && !ticket ? ssoButton(false) : null,
    keyBtn,
    // Tor Browser (and any browser without WebAuthn): no passkey button, so say how to get in instead
    mode === "signin" && !passkeysAvailable() && !state.sso.required
      ? h(
          "p",
          { class: "muted", "data-testid": "no-passkeys" },
          "This browser cannot use passkeys or security keys (Tor Browser turns them off). Sign in with your master password. If your account also asks for a security key, you get a link to approve the sign-in on another device.",
        )
      : null,
    mode === "signin" ? h("p", { class: "switch" }, forgotBtn) : null,
    resendLink,
    offlineLink,
    state.signup === "closed" && mode === "signin"
      ? null
      : h(
          "p",
          { class: "switch" },
          h(
            "button",
            { type: "button", class: "link", onclick: () => renderAuth(mode === "register" ? "signin" : "register") },
            mode === "register" ? "I already have an account" : "Create an account",
          ),
        ),
  );
  authView = { mode, notice, node: form };
  show(header(), form);
}

/**
 * The same words everywhere: the system window behind the button offers this computer (Windows Hello,
 * Touch ID), a phone and a security key, so naming only one of them hides the others (#3257).
 */
function passkeyLabel(kind: "signin" | "unlock"): string {
  return kind === "signin" ? "Sign in with a passkey" : "Unlock with a passkey";
}

/**
 * The emergency kit, shown once: the recovery code, and after sign-up with a device key (audit T-12) the
 * device key too. Continue appears only after the file was downloaded and the owner ticked that it is kept.
 */
function renderRecovery(code: string, replaced = false, mailed = false, deviceKey = "", enroll: SecondFactorSetupRequired["kinds"] | null = null) {
  plainNext();
  // Shown once: the idle timer must not replace this screen before the code is stored.
  disarmAutoLock();
  const next = () => {
    if (enroll) return renderEnroll(enroll);
    if (mailed) return renderAuth("signin", "We sent you a confirmation email. Open the link in it, then sign in with your new master password.");
    if (!client.accountId) return renderAuth("signin", "Sign in with your new master password.");
    armAutoLock();
    resume();
  };
  // The copy is one text file. "Continue" appears only after it was downloaded (and, with a device key, ticked).
  const go = h("button", { type: "button", class: "primary", hidden: true, onclick: next }, "Continue");
  const kept = h("input", { type: "checkbox", name: "kit-kept" });
  const keptField = deviceKey
    ? h("label", { class: "check", hidden: true, "data-testid": "kit-kept" }, kept, h("span", {}, "I saved the recovery code and the device key somewhere I can find them"))
    : null;
  kept.addEventListener("change", () => {
    go.disabled = !kept.checked;
    if (kept.checked) go.focus();
  });
  const save: HTMLButtonElement = h("button", {
    type: "button",
    class: "primary",
    "data-testid": "recovery-download",
    onclick: () => {
      const lines = [t("CAP SECURITY recovery code"), "", code, "", t("Keep this file offline. Anyone who has it can reset your master password.")];
      if (deviceKey) lines.push("", t("Device key (a new device asks for it once, with the master password)"), "", deviceKey);
      void download(new Blob([lines.join("\r\n") + "\r\n"], { type: "text/plain;charset=utf-8" }), deviceKey ? "cap-security-emergency-kit.txt" : "cap-security-recovery-code.txt", "recovery");
      save.textContent = "Download again";
      save.className = "";
      go.hidden = false;
      if (keptField) {
        keptField.hidden = false;
        go.disabled = !kept.checked;
        kept.focus();
      } else go.focus();
    },
  }, deviceKey ? "Download the emergency kit" : "Download the recovery code") as HTMLButtonElement;
  show(
    header(),
    h(
      "section",
      { class: "card" },
      h("h1", {}, replaced ? "Your new recovery code" : deviceKey ? "Your emergency kit" : "Your recovery code"),
      replaced ? h("p", { class: "notice" }, "Your master password was changed and the old recovery code no longer works.") : null,
      mailed ? h("p", { class: "notice", "data-testid": "signup-mailed" }, "We sent a confirmation email. Open the link in it to confirm your address.") : null,
      h("p", {}, "This is shown once. It is the only way back in if you forget your master password. Download it as a text file and keep it offline."),
      h("code", { class: "recovery", "data-testid": "recovery-code" }, code),
      // #3370 (点検書 H-1): also copyable (a phone that cannot save files, a password manager on another device)
      h("p", {}, copyButton(code, "recovery-copy")),
      deviceKey
        ? h(
            "div",
            { "data-testid": "kit-device-key" },
            h("p", {}, "Your device key. This device keeps it; any other phone or computer asks for it once, together with the master password. Without it (and without the recovery code) a new device cannot open the vault."),
            h("code", { class: "recovery", translate: "no", "data-testid": "device-key" }, deviceKey),
          )
        : null,
      keptField,
      h("div", { class: "actions start" }, save, go),
    ),
  );
}

/** A "Copy" button for a code shown once; the clip is cleared after 30 s (clip.ts). */
function copyButton(text: string, testid: string): HTMLButtonElement {
  const b = h("button", { type: "button", class: "ghost", "data-testid": testid }, "Copy") as HTMLButtonElement;
  b.addEventListener("click", () => {
    void copySecret(text).then(
      () => (b.textContent = t("Copied")),
      () => (b.textContent = t("Could not copy")),
    );
  });
  return b;
}

function renderRecover(prefill = "") {
  const err = errorBox();
  const emailIn = h("input", { type: "email", autocomplete: "username", required: true, value: prefill || state.email, autofocus: true });
  const codeIn = h("input", { type: "text", autocomplete: "off", spellcheck: "false", required: true, placeholder: "XXXX-XXXX-…" });
  const pwIn = h("input", { type: "password", autocomplete: "new-password", required: true });
  const pw2In = h("input", { type: "password", autocomplete: "new-password", required: true });
  // ASVS V6.4.3: with two-step sign-in on, the recovery code alone is not enough
  const secondIn = h("input", { type: "text", autocomplete: "one-time-code", spellcheck: "false", placeholder: "123456 / xxxxx-xxxxx" });
  const submit = h("button", { type: "submit", class: "primary" }, "Set new master password");
  let wantHold = false;
  const holdNote = h("p", { class: "muted", hidden: true, "data-testid": "recovery-hold" });
  const holdBtn = h(
    "button",
    {
      type: "button",
      class: "link",
      hidden: true,
      onclick: () => {
        wantHold = true;
        (submit.closest("form") as HTMLFormElement).requestSubmit();
      },
    },
    "I have neither: recover without it after 72 hours",
  );
  show(
    header(),
    h(
      "form",
      {
        class: "card",
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const em = emailIn.value.trim().toLowerCase();
          if (pwIn.value.length < MIN_MASTER_PASSWORD) return err.set(`Use at least ${MIN_MASTER_PASSWORD} characters.`);
          if (pwIn.value !== pw2In.value) return err.set("The two passwords do not match.");
          const bad = await newMasterPasswordError(pwIn.value, em, submit);
          if (bad) return err.set(bad);
          const done = busy(submit, "Recovering…");
          try {
            const sv = secondIn.value.replace(/\s/g, "");
            const second = /^\d{6}$/.test(sv) ? { totp: sv } : sv ? { backupCode: sv } : wantHold ? { hold: true } : {};
            wantHold = false;
            await appOwner();
            const { recoveryCode, unlocked } = await client.recover(em, codeIn.value, pwIn.value, second);
            state.email = em;
            codeIn.value = pwIn.value = pw2In.value = "";
            // The old code is gone: the new one is shown whatever happens to the first sync.
            if (unlocked) await afterUnlock().catch(() => {});
            renderRecovery(recoveryCode, true);
          } catch (e2) {
            done();
            if (e2 instanceof ApiError && e2.body.error === "invalid second factor")
              return err.set("That code from the authenticator app (or backup code) is not right.");
            if (e2 instanceof ApiError && e2.body.error === "second factor required") {
              const at = typeof e2.body.hold_ready_at === "number" ? e2.body.hold_ready_at : null;
              holdBtn.hidden = at !== null;
              holdNote.hidden = at === null;
              if (at !== null)
                holdNote.textContent = `Recovery without two-step sign-in opens at ${new Date(at).toLocaleString()}. A mail with a link to cancel it went to the account's address. Come back then with the same recovery code.`;
              return err.set("Two-step sign-in is on for this account. Enter a code from your authenticator app or a backup code.");
            }
            if (e2 instanceof ApiError && e2.status === 401) return err.set("That email and recovery code do not match.");
            err.set(e2 instanceof Error && e2.message === "invalid recovery code" ? "That is not a valid recovery code." : explain(e2));
          }
        },
      },
      h("h1", {}, "Recover your vault"),
      h("p", { class: "muted" }, "Your recovery code unlocks the vault on this device and sets a new master password. You will get a new recovery code."),
      field("Email", emailIn),
      field("Recovery code", codeIn),
      field("Authenticator app code or backup code (only if two-step sign-in is on)", secondIn),
      field("New master password", pwIn),
      h("p", { class: "pwrules", "data-testid": "pw-rules" }, "Use at least 12 characters. A common password, the service name or your email, or a password found in a data breach is refused."),
      field("Repeat new master password", pw2In),
      err,
      holdNote,
      submit,
      holdBtn,
      h("p", { class: "switch" }, h("button", { type: "button", class: "link", onclick: () => renderAuth("signin") }, "Back to sign in")),
    ),
  );
}

export { renderSecurity } from "./security.ts";

/** After unlocking or signing in: the screen of the address bar, else the item list. */
export function resume() {
  // What the plan includes decides the menu, the band and the item editor: the last value seen on
  // this device first (no flash of a paid feature), then the server's.
  state.can = rememberedCan(state.email) ?? { aliases: false, files: false, free: false };
  redrawNav();
  // The menu's Plan and Your own domains pages show only where the server has them.
  void planOnce(true)
    .then((p) => {
      if (!p) return;
      const plans = !!p?.cloud, domains = !!p?.domains;
      const can = setCan(p);
      if (!can && plans === state.plansOn && domains === state.domainsOn) return;
      state.plansOn = plans;
      state.domainsOn = domains;
      redrawNav();
      refreshBand(document.getElementById("app")!);
    })
    .catch(() => {});
  if (location.pathname === "/" || !openCurrent()) {
    replaceAt("/items");
    renderList();
  }
}

/** "Chrome on Windows" from a user agent string; falls back to a short raw string. */
export function deviceName(ua: string | null): string {
  if (!ua) return "Unknown device";
  if (/cap-cli|node/i.test(ua) && !/Mozilla/.test(ua)) return "Command line";
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return browser && os ? `${browser} on ${os}` : browser || os || ua.slice(0, 60);
}

const PASSCODE_GONE = "The passcode was turned off: too many wrong tries, or the session on this device ended. Enter your master password.";

/** #5169: the lock screen of a device with a passcode: four digits open the vault (they are sent as soon as typed). */
function renderPasscode(reason: string) {
  const err = errorBox();
  const code = passcodeInput("passcode", "passcode");
  code.required = true;
  code.autofocus = true;
  code.autocomplete = "off";
  const submit = h("button", { type: "submit", class: "primary" }, "Unlock");
  let sending = false;
  const send = async () => {
    if (sending) return;
    if (!PASSCODE.test(code.value)) return err.set("The passcode is 4 digits.");
    sending = true;
    err.set("");
    const done = busy(submit, "Unlocking…");
    const digits = code.value;
    code.value = "";
    let opened = false;
    try {
      const r = await timedOpen("unlock", () => keeper.openWithPasscode(digits));
      if (!r.ok) {
        dropTiming();
        if (r.left === 0) return client.token ? renderLocked(PASSCODE_GONE, true) : renderAuth("signin", "Your session ended. Sign in again.");
        done();
        sending = false;
        err.set(r.left === 1 ? "Wrong passcode. 1 try left, then the master password is needed." : `Wrong passcode. ${r.left} tries left.`);
        return code.focus();
      }
      opened = true;
      await afterUnlock();
      resume();
    } catch (e2) {
      dropTiming();
      if (e2 instanceof ApiError && e2.status === 401) {
        client.token = null;
        await keeper.forget();
        return renderAuth("signin", "Your session ended. Sign in again.");
      }
      // the digits were right but the vault could not be read (no connection): locked again, the passcode still opens it
      if (opened && (await keeper.restore().catch(() => "none")) === "open") return lockVault(explain(e2), true);
      if (opened) return renderLocked(explain(e2), true);
      done();
      sending = false;
      err.set(passcodeError(e2));
      code.focus();
    }
  };
  code.addEventListener("input", () => {
    if (PASSCODE.test(code.value)) void send();
  });
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => void signOut() }, "Sign out")),
    h(
      "form",
      {
        class: "card",
        onsubmit: (e: Event) => {
          e.preventDefault();
          void send();
        },
      },
      h("h1", { "data-testid": "locked" }, "Vault locked"),
      reason ? h("p", { class: "notice" }, reason) : null,
      h("p", { class: "muted", translate: "no" }, state.email),
      field("Passcode (4 digits)", code),
      err,
      submit,
      h("button", { type: "button", class: "ghost full", "data-testid": "use-master", onclick: () => renderLocked(reason, true) }, "Use the master password instead"),
    ),
  );
}

/** `master`: ask for the master password although this device has a passcode. */
export function renderLocked(reason = "", master = false) {
  // #1657: a key-only account has no password to type here: only the key opens it
  const keyOnly = state.keyOnly && passkeysAvailable();
  if (!keyOnly && !master && client.token && keeper.hasPasscode()) return renderPasscode(reason);
  const err = errorBox();
  const pwIn = h("input", { type: "password", autocomplete: "current-password", required: !keyOnly, autofocus: !keyOnly });
  const submit = h("button", { type: "submit", class: "primary", hidden: keyOnly }, "Unlock");
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => void signOut() }, "Sign out")),
    h(
      "form",
      {
        class: "card",
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          const done = busy(submit, "Unlocking…");
          try {
            await appOwner();
            await timedOpen("unlock", () => client.unlock(state.email, pwIn.value));
            pwIn.value = "";
            await afterUnlock();
            resume();
          } catch (e2) {
            done();
            if (e2 instanceof ApiError && e2.status === 401) {
              client.token = null;
              return renderAuth("signin", "Your session ended. Sign in again.");
            }
            err.set(explain(e2));
          }
        },
      },
      h("h1", { "data-testid": "locked" }, "Vault locked"),
      reason ? h("p", { class: "notice" }, reason) : null,
      h("p", { class: "muted", translate: "no" }, state.email),
      keyOnly ? h("p", { class: "muted", "data-testid": "locked-key-only" }, "This vault opens only with a security key.") : field("Master password", pwIn),
      err,
      submit,
      passkeysAvailable()
        ? h(
            "button",
            {
              type: "button",
              class: keyOnly ? "primary full" : "ghost full",
              onclick: async (e: Event) => {
                err.set("");
                const done = busy(e.currentTarget as HTMLButtonElement, "Waiting for passkey…");
                try {
                  await passkeySignIn(state.email);
                } catch (e2) {
                  done();
                  err.set(explain(e2));
                }
              },
            },
            keyOnly ? "Open with a security key" : passkeyLabel("unlock"),
          )
        : null,
      !keyOnly && keeper.hasPasscode() ? h("button", { type: "button", class: "ghost full", "data-testid": "use-passcode", onclick: () => renderLocked(reason) }, "Use the passcode instead") : null,
    ),
  );
}

export const hostOf = (url?: string) => {
  if (!url) return "";
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

export function matches(it: VaultItem, q: string): boolean {
  if (!q) return true;
  const b = it.body as ItemBody;
  return [b.title, b.username, b.url, b.notes, itemSummary(b), b.card_holder, b.full_name, folderOf(b)].some((v) => typeof v === "string" && v.toLowerCase().includes(q));
}

/** v0.31: the list shows only favorites (kept while the page is open). */
let favOnly = false;
/** #1665: the list shows only items holding a site passkey. */
let passkeyOnly = false;
/** v0.32: the folder shown ("" = all, NO_FOLDER = items without one). */
let folderPick = "";
const NO_FOLDER = " none"; // folder names are trimmed, so none starts with a space

export function renderList() {
  // Just unlocked after coming back from the card page: finish the subscription first.
  // #4379: an AI app is waiting for its connection to be approved
  const waiting = edition.pendingPage?.();
  if (waiting) return void waiting();
  if (edition.pendingReturn()) return void renderSecurity("plan");
  navOn("items");
  at("/items");
  const search = h("input", {
    type: "search",
    placeholder: "Search this vault",
    "aria-label": "Search",
    value: state.query,
    autofocus: true,
  });
  const list = h("ul", { class: "items", "data-testid": "items" });
  const count = h("p", { class: "muted" });
  const importLink = h("a", { href: "/account/import", "data-testid": "empty-import" }, "Import");
  importLink.addEventListener("click", (e) => {
    e.preventDefault();
    void renderSecurity("import");
  });
  const emptyHelp = h(
    "div",
    { class: "empty-help", "data-testid": "empty-help", hidden: true },
    h("p", {}, "Press New item to save your first login, card or note."),
    client.isOffline ? null : h("p", {}, h("span", {}, "Coming from another password manager or a browser? Bring everything at once:"), " ", importLink),
  );
  // v0.31: favorites come first; the filter shows only them
  const favFilter = h("button", { type: "button", class: "ghost fav-filter", "aria-pressed": String(favOnly), "data-testid": "fav-filter" }, "★ Favorites");
  favFilter.addEventListener("click", () => {
    favOnly = !favOnly;
    draw();
  });
  const passkeyFilter = h("button", { type: "button", class: "ghost fav-filter", "aria-pressed": String(passkeyOnly), "data-testid": "passkey-filter" }, "Has passkey");
  passkeyFilter.addEventListener("click", () => {
    passkeyOnly = !passkeyOnly;
    draw();
  });
  const isPasskey = (it: VaultItem) => hasPasskey(it.body as ItemBody | null);
  const folderSel = h("select", { "aria-label": "Folder", "data-testid": "folder-filter", class: "folder-filter" });
  folderSel.addEventListener("change", () => {
    folderPick = folderSel.value;
    draw();
  });
  const inFolder = (it: VaultItem) => {
    if (!folderPick) return true;
    const f = folderOf(it.body as ItemBody);
    return folderPick === NO_FOLDER ? !f : f.toLowerCase() === folderPick.toLowerCase();
  };
  const isFav = (it: VaultItem) => (it.body as ItemBody | null)?.favorite === true;
  const canWrite = (it: VaultItem) => {
    const v = vaultOf(it.vault_id);
    return v.kind !== "emergency" && v.role !== "read";
  };
  const star = (it: VaultItem) => {
    const on = isFav(it);
    const label = on ? "Remove from favorites" : "Add to favorites";
    if (!canWrite(it)) return on ? h("span", { class: "fav on", title: "Favorite" }, "★") : null;
    const btn = h("button", { type: "button", class: on ? "fav on" : "fav", "aria-pressed": String(on), "aria-label": label, title: label, "data-testid": "fav" }, on ? "★" : "☆");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const body: ItemBody = { ...(it.body as ItemBody) };
      if (on) delete body.favorite;
      else body.favorite = true;
      try {
        const rev = await guarded(() => client.putItem(it.id, it.revision, body, it.vault_id));
        if (rev === undefined) return;
        items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409)) count.textContent = explain(e);
        await guarded(refresh);
      }
      draw();
    });
    return btn;
  };

  const draw = () => {
    const q = state.query.trim().toLowerCase();
    const anyFav = [...items.values()].some(isFav);
    if (!anyFav) favOnly = false;
    favFilter.hidden = !anyFav;
    favFilter.setAttribute("aria-pressed", String(favOnly));
    const anyPasskey = [...items.values()].some(isPasskey);
    if (!anyPasskey) passkeyOnly = false;
    passkeyFilter.hidden = !anyPasskey;
    passkeyFilter.setAttribute("aria-pressed", String(passkeyOnly));
    const names = folderNames([...items.values()].map((it) => it.body as ItemBody));
    if (folderPick && folderPick !== NO_FOLDER && !names.some((n) => n.toLowerCase() === folderPick.toLowerCase())) folderPick = "";
    if (!names.length) folderPick = "";
    folderSel.hidden = !names.length;
    folderSel.replaceChildren(
      h("option", { value: "" }, "All folders"),
      ...names.map((n) => h("option", { value: n, translate: "no" }, n)),
      h("option", { value: NO_FOLDER }, "No folder"),
    );
    folderSel.value = folderPick;
    const rows = [...items.values()]
      .filter((it) => it.body && matches(it, q) && (!favOnly || isFav(it)) && (!passkeyOnly || isPasskey(it)) && inFolder(it))
      .sort((a, b) => Number(isFav(b)) - Number(isFav(a)) || String((a.body as ItemBody).title).localeCompare(String((b.body as ItemBody).title)));
    list.replaceChildren(
      ...rows.map((it) => {
        const b = it.body as ItemBody;
        return h(
          "li",
          { class: "item-row" },
          h(
            "button",
            { type: "button", class: "item", onclick: () => renderEdit(it) },
            h("span", { class: "title", translate: b.title ? "no" : false }, b.title || "(untitled)"),
            subLine([
              [itemKind(b) === "note" ? "" : itemSummary(b), true],
              [itemKind(b) === "note" ? itemSummary(b) : "", false],
              [hostOf(b.url), true],
              [folderPick || !folderOf(b) ? "" : `📁 ${folderOf(b)}`, true],
              [hasTotp(b) ? "2FA" : "", false],
              [isPasskey(it) ? "Passkey" : "", false],
              [it.vault_id === client.personalVaultId ? "" : vaultLabel(vaultOf(it.vault_id)), false],
            ]),
          ),
          star(it),
        );
      }),
    );
    count.textContent =
      (items.size === 0 ? "No items yet." : `${rows.length} of ${items.size} items`) +
      (unreadable.size ? ` · ${unreadable.size} could not be decrypted on this device` : "");
    // #3372 (H-10): an empty vault says what to do next
    emptyHelp.hidden = items.size !== 0 || unreadable.size !== 0;
  };
  search.addEventListener("input", () => {
    state.query = search.value;
    draw();
  });
  draw();

  const offline = client.isOffline;
  const snapNote = h("p", { class: "notice", "data-testid": "offline-note" });
  const newBtn = () => h("button", { type: "button", class: "primary", onclick: () => renderEdit(null) }, "New item");
  if (offline) {
    const n = client.pendingCount;
    const head = h("span", {}, "Offline copy.");
    const tail = n === 1 ? "1 change is kept on this device and sent when you sign in online." : n ? `${n} changes are kept on this device and sent when you sign in online.` : "Changes are kept on this device and sent when you sign in online.";
    snapNote.append(head, " ", h("span", {}, tail));
    void loadSnapshot().then((s) => {
      if (s) head.textContent = `Offline copy saved ${savedAt(s)}.`;
    });
  }
  if (offline)
    return show(
      h("section", { class: "card wide" }, h("h1", { class: "visually-hidden" }, "Items"), snapNote, h("div", { class: "row" }, search, folderSel, favFilter, passkeyFilter, newBtn()), count, emptyHelp, list),
    );
  const sent = sentNotice.lines;
  sentNotice.lines = [];
  show(
    h(
      "section",
      { class: "card wide" },
      h("h1", { class: "visually-hidden" }, "Items"),
      sent.length ? h("div", { class: "notice", "data-testid": "offline-sent" }, ...sent.map((l) => h("p", {}, l))) : null,
      emailBanner(),
      // #5699: one nudge at a time: the second step waits until the passcode one is gone
      passcodeHint() ?? secondStepHint(),
      h("div", { class: "row" }, search, folderSel, favFilter, passkeyFilter, newBtn()),
      count,
      emptyHelp,
      list,
      trashLink(),
    ),
  );
}

// the signed-in frame (src/ui/shell.ts): the side menu lists the screens that used to be buttons above the list
const online = () => !client.isOffline;
setupShell({
  appName: state.appName,
  nav: [
    { key: "items", label: "Items", icon: ICON.items, href: "/items" },
    {
      key: "aliases",
      label: "Aliases",
      icon: ICON.alias,
      when: () => online() && state.aliasesOn && state.can.aliases,
      children: [
        { key: "aliases/list", label: "Your aliases", icon: "", href: "/aliases" },
        { key: "aliases/settings", label: "Settings", icon: "", href: "/aliases/settings" },
      ],
    },
    { key: "check", label: "Check", icon: ICON.check, href: "/check", when: online },
    { key: "trash", label: "Trash", icon: ICON.trash, href: "/trash", when: online },
    {
      key: "security",
      label: "Security",
      icon: ICON.security,
      when: online,
      children: SECURITY_PAGES.map(([k, label]) => ({ key: `security/${k}`, label, icon: "", href: `/security/${k}` })),
    },
  ],
  // the account menu (top right): what is not about protecting the vault
  account: [
    {
      label: "Sharing",
      items: [
        { key: "sharing/you", label: "Your contact code", icon: "", href: "/sharing", when: online },
        { key: "sharing/vaults", label: "Shared vaults", icon: "", href: "/sharing/vaults", when: online },
      ],
    },
    {
      label: "Your data",
      items: DATA_PAGES.map(([k, label]) => ({ key: `account/${k}`, label, icon: "", href: `/account/${k}`, when: online })),
    },
    {
      label: "Account",
      items: ACCOUNT_PAGES.map(([k, label]) => ({
        key: `account/${k}`,
        label,
        icon: "",
        href: `/account/${k}`,
        when: k === "plan" ? () => online() && state.plansOn : online,
      })),
    },
    {
      label: "Support",
      items: [
        { key: "support/list", label: "Your requests", icon: "", href: "/support", when: online, testid: "support-open" },
        { key: "support/new", label: "New request", icon: "", href: "/support/new", when: online },
        // #3355: the last unlocks' times, kept on this device (also offline)
        { key: "support/diagnostics", label: "Diagnostics", icon: "", href: "/support/diagnostics", testid: "diagnostics-open" },
      ],
    },
  ],
  lock: () => lockVault(),
  signOut: () => void signOut(),
  who: () => state.email,
  open: () => client.personalVaultId !== null,
  footer: () => edition.footer?.(),
  band: () => (online() && state.can.free ? edition.band?.() ?? null : null),
});

// one path per screen (src/ui/router.ts)
const findItem = (id: string) => [...items.values()].find((it) => it.id === id);
whenReady(() => client.personalVaultId !== null);
route(/^\/$/, () => {
  replaceAt("/items");
  renderList();
});
route(/^\/items\/?$/, () => renderList());
route(/^\/items\/new$/, (_m, q) => {
  const k = ITEM_KINDS.find((x) => x.value === q.get("kind"));
  renderEdit(null, k ? k.value : "login");
});
route(/^\/items\/([^/]+)$/, (m) => {
  const it = findItem(m[1]);
  if (it) return renderEdit(it);
  replaceAt("/items");
  renderList();
});
// the paid features' introduction (the band and the plan page link here; an edition without plans has none)
route(/^\/premium$/, () => (edition.premiumPage ? edition.premiumPage() : (replaceAt("/items"), renderList())));
route(/^\/aliases\/?$/, () => renderAliases());
route(/^\/aliases\/settings$/, () => renderAliases("", "settings"));
// the old pages: creating an alias moved into the item (Generate), the forwarding address into Settings
route(/^\/aliases\/(new|forward|domains)$/, () => {
  replaceAt("/aliases/settings");
  return renderAliases("", "settings");
});
route(/^\/sharing\/?$/, () => renderSharing());
route(/^\/sharing\/vaults$/, () => renderSharing("", "vaults"));
route(/^\/sharing\/vaults\/([^/]+)$/, (m) => renderSharing("", m[1]));
route(/^\/check$/, () => renderAudit());
route(/^\/support\/diagnostics$/, () => renderDiagnostics());
route(/^\/trash$/, () => renderTrash());
route(/^\/security\/?$/, () => renderSecurity());
route(/^\/security\/([a-z-]+)$/, (m) => {
  if (!isSecurityPage(m[1])) return renderSecurity();
  // the account pages used to be under /security: old links keep working
  if (isAccountPage(m[1])) replaceAt(pagePath(m[1]));
  return renderSecurity(m[1]);
});
route(/^\/account\/([a-z-]+)$/, (m) => (isSecurityPage(m[1]) && isAccountPage(m[1]) ? renderSecurity(m[1]) : renderSecurity()));
route(/^\/support\/?$/, () => renderSupport());
route(/^\/support\/new$/, () => renderSupport("new"));
route(/^\/support\/([^/]+)$/, (m) => renderThread(m[1]));
