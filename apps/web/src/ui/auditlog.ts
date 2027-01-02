// #5728 (EU CRA Annex I (2)(l)): the person's own audit log, on by default, may be turned off here
// (Security > Signed-in devices). The screen says what that weakens before the switch; the master password is asked.
// What is still recorded when it is off: docs/LOGGING.md "When a person turns the audit log off".
import { ApiError } from "@cap/core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { translateTree } from "../i18n/index.ts";

export function auditLogSection(): { el: HTMLElement; load: () => Promise<void> } {
  const status = h("p", { class: "muted", "data-testid": "audit-status" });
  const err = errorBox();
  const master = h("input", { type: "password", name: "audit-master", autocomplete: "current-password" });
  const btn = h("button", { type: "button", class: "ghost full", "data-testid": "audit-toggle" }, "Turn off the activity log");
  let on = true;
  const el = h(
    "section",
    { class: "audit-log", "data-testid": "audit-section" },
    h("h3", {}, "Activity log"),
    h("p", { class: "muted" }, "The server records the security events of your account: sign-ins, reads of the vault, changes to items, devices and keys, with the time and the address. Nothing of the vault's contents is in it. It is kept for 396 days, the address for 90."),
    h(
      "p",
      { class: "muted", "data-testid": "audit-effect" },
      "If you turn it off, your own protection is weaker: when someone else gets into your account, neither you nor the support desk can find out afterwards when and from where they signed in or what they read, and the operator's watch for stolen accounts no longer sees your sign-ins. Failures and refused attempts, payments, recovery, sharing and this switch itself are still recorded, because they stop password guessing and abuse. Mails about new devices and key changes still come.",
    ),
    status,
    field("Master password", master),
    err,
    btn,
  );
  const paint = () => {
    status.textContent = on ? "On: security events of this account are recorded." : "Off: only failures, refusals, payments, recovery and sharing are recorded.";
    btn.textContent = on ? "Turn off the activity log" : "Turn the activity log back on";
    btn.className = on ? "danger full" : "ghost full";
    translateTree(el);
  };
  btn.addEventListener("click", async () => {
    err.set("");
    if (!master.value) {
      err.set("Enter your master password first.");
      return master.focus();
    }
    if (on && !confirm("Turn off the activity log? You will not be able to see afterwards who signed in to your account or what they read.")) return;
    const done = busy(btn, on ? "Turning off…" : "Turning on…");
    try {
      on = (await guarded(() => client.setAuditLog(state.email, master.value, !on))) ?? on;
      master.value = "";
    } catch (e) {
      err.set(e instanceof ApiError && e.status === 403 ? "Wrong master password." : explain(e));
    } finally {
      done();
    }
    paint();
  });
  const load = async () => {
    const r = await guarded(() => client.auditLogOn());
    if (typeof r === "boolean") on = r;
    paint();
  };
  return { el, load };
}
