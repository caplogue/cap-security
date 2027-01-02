// ---------- the recovery code made again while signed in (#5864) ----------
// For whoever no longer has the paper (or never wrote it down): the open vault's key is wrapped under a new
// code here, and only that and the code's proof go to the server (apps/server/src/routes/recovery.ts). The new
// code is shown once; the server's copy is replaced only after it was typed back from the paper, so leaving
// before that keeps the old code working. Asks for the master password, and for the second step when the
// account has one (a touch of the security key, or a code from the authenticator app or a backup code).
// Nothing else changes: the master password, passkeys, security keys and the other devices stay as they are.

import { ApiError, parseRecoveryCode } from "@cap/core";
import { busy, download, errorBox, explain, field, h } from "./dom.ts";
import { client, state } from "./state.ts";
import { touchSecurityKey } from "../webauthn.ts";
import { t } from "../i18n/index.ts";

/** The code as typed from paper, in one form: letters upper case, no spaces or dashes. */
const plainCode = (v: string) => v.toUpperCase().replace(/[\s-]/g, "");

const codeError = (e: unknown): string =>
  e instanceof ApiError && e.status === 403 && /invalid credentials/.test(e.message)
    ? "Wrong master password."
    : e instanceof ApiError && e.status === 401
      ? "The second step was not right. Try again with your security key, the app's current code or an unused backup code."
      : e instanceof ApiError && e.status === 403 && /second factor/.test(e.message)
        ? "This account has a second step. Touch your security key, or type a code from your authenticator app or a backup code."
        : e instanceof ApiError && e.status === 429
          ? "Too many wrong tries. Wait a while, then try again."
          : e instanceof ApiError && e.status === 409
            ? "Your vault changed on another device. Lock the vault, open it again, and make the code again."
            : explain(e);

export function recoveryCodeSection(): { el: HTMLElement; load: () => Promise<void> } {
  const el = h("div", { class: "section", "data-testid": "recovery-code-section" });
  const done = h("p", { class: "notice", role: "status", hidden: true, "data-testid": "recovery-code-replaced" });

  const start = (): void => {
    const go = h("button", { type: "button", class: "primary", "data-testid": "recovery-code-new" }, "Make a new recovery code") as HTMLButtonElement;
    go.addEventListener("click", () => {
      done.hidden = true;
      void confirmStep(client.newRecoveryCode());
    });
    el.replaceChildren(
      h("p", {}, "The recovery code is the way back in when you forget your master password. If you no longer have it, or are not sure which one is current, make a new one here. You do not need the old code."),
      h("p", { class: "muted" }, "The old code keeps working until you have written the new one down and typed it back. Your master password, passkeys, security keys and signed-in devices do not change."),
      done,
      go,
    );
  };

  const confirmStep = async (code: string): Promise<void> => {
    const err = errorBox();
    let s: { totp: boolean; backup_codes: number } = { totp: false, backup_codes: 0 };
    try {
      s = await client.secondFactors();
    } catch {
      // asked again below: the server says which step it wants
    }
    const typed = h("input", { type: "text", name: "recovery-code-typed", autocomplete: "off", spellcheck: false, placeholder: "XXXX-XXXX-…", required: true });
    const master = h("input", { type: "password", name: "recovery-code-master", autocomplete: "current-password", required: true });
    const second = h("input", { type: "text", name: "recovery-code-second", autocomplete: "one-time-code", inputmode: "text", spellcheck: false });
    const secondField = s.totp || s.backup_codes > 0 ? field("Code from your authenticator app or a backup code (if you use one)", second) : null;
    const save = h("button", { type: "button", class: "ghost", "data-testid": "recovery-code-download" }, "Download as a text file") as HTMLButtonElement;
    save.addEventListener("click", () => {
      const lines = [t("CAP SECURITY recovery code"), "", code, "", t("Keep this file offline. Anyone who has it can reset your master password.")];
      void download(new Blob([lines.join("\r\n") + "\r\n"], { type: "text/plain;charset=utf-8" }), "cap-security-recovery-code.txt", "recovery");
    });
    const cancel = h("button", { type: "button", class: "ghost", "data-testid": "recovery-code-cancel" }, "Cancel (keep the old code)") as HTMLButtonElement;
    cancel.addEventListener("click", start);
    const submit = h("button", { type: "submit", class: "primary", "data-testid": "recovery-code-save" }, "Replace the recovery code") as HTMLButtonElement;
    const form = h(
      "form",
      {
        onsubmit: async (e: Event) => {
          e.preventDefault();
          err.set("");
          try {
            parseRecoveryCode(typed.value.trim());
          } catch {
            return err.set("That is not a recovery code. Type all the groups of letters and numbers from your paper.");
          }
          if (plainCode(typed.value) !== plainCode(code)) {
            typed.focus();
            return err.set("The code you typed does not match the new code. Check your paper and type it again.");
          }
          const stop = busy(submit, "Replacing…");
          try {
            const o = await client.recoveryCodeOptions(state.email, master.value);
            const answer = second.value.trim();
            let proof = {};
            if (o.second) {
              if (answer) proof = /^\d{6}$/.test(answer.replace(/\s/g, "")) ? { totp: answer.replace(/\s/g, "") } : { backupCode: answer };
              else if (o.kinds.includes("security_key") && o.options) proof = { challengeId: o.challengeId, credential: await touchSecurityKey(o.options) };
              else {
                stop();
                second.focus();
                return err.set("This account has a second step. Type a code from your authenticator app or a backup code.");
              }
            }
            await client.replaceRecoveryCode(state.email, master.value, code, proof);
            master.value = typed.value = second.value = "";
            done.textContent = ("Your recovery code was replaced. The old one no longer works. Keep the paper somewhere safe; if you saved the code in a file, delete the file now.");
            done.hidden = false;
            start();
          } catch (e2) {
            stop();
            err.set(codeError(e2));
          }
        },
      },
      field("Type the new code from your paper", typed),
      field("Master password", master),
      secondField,
      err,
      h("div", { class: "actions start" }, submit, cancel),
    );
    el.replaceChildren(
      h("h2", {}, "Your new recovery code"),
      h("p", {}, "Write it on paper now, exactly as shown, and keep the paper somewhere safe. It is shown once."),
      h("code", { class: "recovery", translate: "no", "data-testid": "recovery-code-shown" }, code),
      h("p", { class: "muted" }, "If you download it as a file, copy it onto paper and then delete the file: anyone who finds the file can reset your master password."),
      h("p", {}, save),
      h("p", { class: "muted" }, "Until you type it back below, the old code stays the one that works."),
      form,
    );
    typed.focus();
  };

  return {
    el,
    load: async () => start(),
  };
}

