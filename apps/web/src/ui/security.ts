// ---------- Security and account pages: one page per feature ----------
// What protects the vault (how it is unlocked, who and what can reach it) has its own page under
// /security/<page>, shown as a group in the side menu. What is about the account and its data
// (plan, export and import, the offline copy, deleting the account) is under /account/<page>, in
// the account menu at the top right. A feature's section keeps its own content; on its page the
// page title (h1) replaces the section's own heading.

import { createPasskey, passkeysAvailable } from "../webauthn.ts";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { ApiError } from "@cap/core";
import { client, state } from "./state.ts";
import { guarded } from "./install.ts";
import { offlineSection } from "./offline.ts";
import { edition } from "../edition.ts";
import { exportSection } from "./transfer.ts";
import { deleteAccountSection } from "./account.ts";
import { emergencySection, mcpSection } from "./mcp.ts";
import { secondStepPage } from "./second.ts";
import { deviceKeySection } from "./devicekey.ts";
import { deviceName, header, renderList } from "./screens.ts";
import { at } from "./router.ts";
import { navOn } from "./shell.ts";

export const SECURITY_PAGES = [
  ["passkeys", "Passkeys"],
  ["keys", "Second step"],
  ["device-key", "Device key"],
  ["devices", "Signed-in devices"],
  ["emergency", "Emergency access"],
  ["agents", "AI agent access"],
] as const;
/** the account menu: the account's data, then the account itself */
export const DATA_PAGES = [
  ["export", "Export"],
  ["import", "Import"],
  ["offline", "Offline copy"],
] as const;
export const ACCOUNT_PAGES = [
  ["plan", "Plan"],
  ["delete", "Delete account"],
] as const;
const ALL_PAGES = [...SECURITY_PAGES, ...DATA_PAGES, ...ACCOUNT_PAGES];
export type SecurityPage = (typeof ALL_PAGES)[number][0];
export const isSecurityPage = (p: string): p is SecurityPage => ALL_PAGES.some(([k]) => k === p);
/** whether the page is under /account (in the account menu) rather than /security */
export const isAccountPage = (p: string): boolean => [...DATA_PAGES, ...ACCOUNT_PAGES].some(([k]) => k === p);
export const pagePath = (p: SecurityPage): string => `/${isAccountPage(p) ? "account" : "security"}/${p}`;

/** The section's own first heading goes: the page title says it already. */
function bare(el: HTMLElement): HTMLElement {
  el.querySelector(":scope > h2")?.remove();
  return el;
}

/** A 403 from a passkey change: the re-entered master password was wrong. */
const passkeyError = (e: unknown) => (e instanceof ApiError && e.status === 403 ? "Wrong master password." : explain(e));

function passkeysPage(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  // Adding or removing a passkey asks for the master password again (audit T-04)
  const master = h("input", { type: "password", name: "passkey-master", autocomplete: "current-password" });
  const list = h("ul", { class: "items", "data-testid": "passkeys" });
  const load = async () => {
    const r = await guarded(() => client.listPasskeys());
    if (!r) return;
    list.replaceChildren(
      ...r.passkeys.map((p) =>
        h(
          "li",
          { class: "pk" },
          h("span", {}, `Passkey added ${new Date(p.created_at).toLocaleString()}`),
          h(
            "button",
            {
              type: "button",
              class: "danger",
              onclick: async () => {
                err.set("");
                if (!master.value) {
                  master.focus();
                  return err.set("Enter your master password to remove a passkey.");
                }
                if (!confirm("Remove this passkey? It will no longer unlock the vault.")) return;
                try {
                  await guarded(() => client.deletePasskey(p.id, state.email, master.value));
                  master.value = "";
                } catch (e) {
                  return err.set(passkeyError(e));
                }
                await load();
              },
            },
            "Remove",
          ),
        ),
      ),
    );
    if (!r.passkeys.length) list.append(h("li", { class: "muted pk" }, "No passkeys yet."));
  };
  const add = h("button", { type: "button", class: "primary", disabled: !passkeysAvailable() }, "Add a passkey");
  add.addEventListener("click", async () => {
    err.set("");
    if (!master.value) {
      master.focus();
      return err.set("Enter your master password to add a passkey.");
    }
    const done = busy(add, "Waiting for passkey…");
    try {
      const ch = await guarded(() => client.passkeyRegistrationOptions(state.email, master.value));
      if (!ch) return;
      const created = await createPasskey(ch);
      if (!created.prf) {
        done();
        return err.set(
          "This authenticator cannot unlock the vault (it does not support the PRF extension), so it was not added. Keep using your master password, or try another passkey provider.",
        );
      }
      await guarded(() => client.addPasskey(ch.challenge_id, created.credential, created.prf!));
      created.prf.fill(0);
      master.value = "";
      done();
      await load();
    } catch (e) {
      done();
      err.set(passkeyError(e));
    }
  });
  const el = h(
    "div",
    {},
    h(
      "p",
      { class: "muted" },
      "A passkey can unlock this vault instead of the master password. Only passkeys whose authenticator supports the PRF extension can be added. Your master password and recovery code keep working.",
    ),
    passkeysAvailable() ? null : h("p", { class: "notice" }, "This browser does not support passkeys."),
    list,
    field("Master password", master),
    h("p", { class: "muted" }, "Asked again to add or remove a passkey."),
    err,
    add,
  );
  return { el, load };
}

function devicesPage(): { el: HTMLElement; load: () => Promise<void> } {
  const devList = h("ul", { class: "items", "data-testid": "sessions" });
  const devErr = errorBox();
  const revokeOthers = h("button", { type: "button", class: "ghost full" }, "Sign out all other devices");
  const load = async () => {
    devErr.set("");
    const r = await guarded(() => client.listSessions());
    if (!r) return;
    devList.replaceChildren(
      ...r.sessions.map((s) =>
        h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", {}, deviceName(s.ua)),
            s.current ? h("span", { class: "tag" }, "This device") : null,
            h("span", { class: "sub" }, [s.ip ?? "", `last used ${new Date(s.last_seen_at).toLocaleString()}`].filter(Boolean).join(" · ")),
          ),
          s.current
            ? null
            : h(
                "button",
                {
                  type: "button",
                  class: "danger",
                  onclick: async () => {
                    try {
                      await guarded(() => client.revokeSessions(s.id));
                    } catch (e) {
                      devErr.set(explain(e));
                    }
                    await load();
                  },
                },
                "Sign out",
              ),
        ),
      ),
    );
    revokeOthers.hidden = r.sessions.length < 2;
  };
  revokeOthers.addEventListener("click", async () => {
    if (!confirm("Sign out every other device? They will need the master password or a passkey again.")) return;
    await guarded(() => client.revokeSessions());
    await load();
  });
  const el = h(
    "div",
    {},
    h("p", { class: "muted" }, "Signing a device out ends its session. It cannot read the vault without the master password or a passkey anyway."),
    devList,
    devErr,
    revokeOthers,
  );
  return { el, load };
}

/** One Security or account page (/security/<page>, /account/<page>). A notice shows at the top (e.g. after a payment). */
export async function renderSecurity(page: SecurityPage = "passkeys", notice = "") {
  const path = pagePath(page);
  navOn(path.slice(1));
  at(path);
  const title = ALL_PAGES.find(([k]) => k === page)![1];
  let body: HTMLElement | null = null;
  let load: () => unknown = () => undefined;
  switch (page) {
    case "passkeys":
    case "devices": {
      const p = page === "passkeys" ? passkeysPage() : devicesPage();
      body = p.el;
      load = p.load;
      break;
    }
    case "keys": {
      const p = secondStepPage();
      body = p.el;
      load = p.load;
      break;
    }
    case "device-key": {
      const p = deviceKeySection();
      body = p.el;
      load = p.load;
      break;
    }
    case "plan": {
      const el = await edition.planSection();
      body = el ? bare(el) : h("p", { class: "muted" }, "This server has no plans.");
      break;
    }
    case "export":
    case "import":
      body = bare(exportSection(page));
      break;
    case "offline": {
      const p = offlineSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "emergency":
    case "agents": {
      const p = page === "emergency" ? emergencySection() : mcpSection();
      body = bare(p.el);
      load = p.load;
      break;
    }
    case "delete":
      body = bare(deleteAccountSection());
      break;
  }
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back")),
    h("section", { class: "card wide", "data-testid": `security-${page}` }, h("h1", {}, title), notice ? h("p", { class: "notice", role: "status" }, notice) : null, body),
  );
  await load();
}
