// ---------- remote MCP tokens (Security screen) ----------

import { ApiError, type EmergencyContact, type ItemBody, type McpScope, type McpTokenInfo } from "@cap/core";
import { busy, type Child, errorBox, explain, field, h } from "./dom.ts";
import { explainMcpToken } from "./explain.ts";
import { client, items, state } from "./state.ts";
import { emergencyVaults, load } from "./autolock.ts";
import { guarded } from "./install.ts";
import { hostOf, matches } from "./screens.ts";
import { copy } from "./pwcheck.ts";
import { qrSvg } from "./qr.ts";
import { OLD_KEY_NOTICE, contactError } from "./contact.ts";
import { edition } from "../edition.ts";

const DAY_MS = 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 10 * 60 * 1000;
const accessLabel = (a: EmergencyContact["access"]) => (a === "takeover" ? "take over" : "view only");

function emergencyStateText(e: EmergencyContact, asGrantor: boolean): string {
  if (e.state === "granted") return asGrantor ? "has access now" : "access granted";
  if (e.state === "requested") {
    // The server sets opens_at; this device's clock may run a little behind it, which
    // would turn "3 days" into 3.00001 → "4". Allow 10 minutes of skew before rounding up.
    const left = Math.max(0, Math.ceil(((e.opens_at ?? 0) - Date.now() - CLOCK_SKEW_MS) / DAY_MS));
    return asGrantor ? `requested access — opens in ${left} day(s) unless you reject` : `requested — opens in ${left} day(s) unless rejected`;
  }
  return "no request";
}

/** Emergency access: trusted contacts (I am the grantor) and accounts that trust me. */
export function emergencySection(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  const trusted = h("ul", { class: "items", "data-testid": "emergency-trusted" });
  const trustedBy = h("ul", { class: "items", "data-testid": "emergency-trusted-by" });
  const viewer = h("div", { hidden: true, "data-testid": "emergency-viewer" });
  const myCode = h("code", { class: "recovery", "data-testid": "contact-code" });
  const copyCode = h("button", { type: "button", class: "ghost" }, "Copy");
  copyCode.addEventListener("click", () => void copy(myCode.textContent ?? "", copyCode));
  // #1763: the v2 code is short enough for a QR code another phone can scan
  const myQr = h("div", { class: "qr-box", hidden: true, "data-testid": "contact-qr" });
  const showQr = h("button", { type: "button", class: "ghost", "aria-expanded": "false" }, "Show QR code");
  showQr.addEventListener("click", () => {
    const open = myQr.hidden;
    myQr.replaceChildren(open && myCode.textContent ? qrSvg(myCode.textContent, 200, "QR code of your contact code") : "");
    myQr.hidden = !open;
    showQr.setAttribute("aria-expanded", String(open));
    showQr.textContent = open ? "Hide QR code" : "Show QR code";
  });
  const oldKey = h("p", { class: "notice", hidden: true, "data-testid": "old-key-notice" }, OLD_KEY_NOTICE);
  const resealBtn = h("div", { "data-testid": "emergency-reseal" });
  const reseal = h("div", {});
  const code = h("input", { type: "text", name: "contact-code", "aria-label": "Their contact code", placeholder: "Their contact code", autocomplete: "off", spellcheck: "false" });
  const access = h("select", { name: "emergency-access", "aria-label": "What they may do" }, h("option", { value: "view" }, "View only"), h("option", { value: "takeover" }, "Take over"));
  const wait = h("input", { type: "number", name: "emergency-wait", min: "1", max: "90", value: "7", "aria-label": "Waiting period in days" });
  const add = h("button", { type: "button", class: "ghost" }, "Add trusted contact");

  const act = (label: string, cls: string, f: () => Promise<unknown>, ask?: string) =>
    h(
      "button",
      {
        type: "button",
        class: cls,
        onclick: async () => {
          if (ask && !confirm(ask)) return;
          err.set("");
          try {
            await guarded(f);
          } catch (e) {
            err.set(explain(e));
          }
          await load();
        },
      },
      label,
    );

  const row = (e: EmergencyContact, asGrantor: boolean, ...buttons: Child[]) =>
    h(
      "li",
      { class: "pk" },
      h(
        "span",
        { class: "dev" },
        h("strong", {}, e.email),
        h("span", { class: "tag" }, accessLabel(e.access)),
        h("span", { class: "sub" }, `${e.wait_days}-day wait · ${emergencyStateText(e, asGrantor)}`),
        // #1811: sealed to the contact's X25519 key only (not yet post-quantum)
        e.seal === 1 && !e.stale ? h("span", { class: "tag", "data-testid": "emergency-old-key", title: OLD_KEY_NOTICE }, "Old key") : null,
        asGrantor && e.upgrade_offered ? h("span", { class: "tag ok", "data-testid": "emergency-upgrade-offered" }, "New key offered") : null,
        // audit T-11: a recovery made a new vault key; the contact still holds the old one
        e.stale
          ? h(
              "span",
              { class: "sub", "data-testid": "emergency-stale" },
              asGrantor
                ? "Your account was recovered since. Remove this contact and add them again to give them the new key."
                : "This account was recovered since. Its owner has to name you as a trusted contact again.",
            )
          : null,
      ),
      h("span", { class: "row end" }, ...buttons),
    );

  const openVault = async (e: EmergencyContact) => {
    const vaultId = await client.openEmergencyVault(e.id);
    emergencyVaults.add(vaultId);
    const r = await client.sync({});
    const rows = r.items.filter((it) => it.vault_id === vaultId && it.body).sort((a, b) => String(a.body!.title).localeCompare(String(b.body!.title)));
    viewer.replaceChildren(
      h("h3", {}, `${e.email}'s vault (${accessLabel(e.access)})`),
      h(
        "ul",
        { class: "items" },
        ...rows.map((it) => {
          const b = it.body as ItemBody;
          const cp = h("button", { type: "button", class: "ghost", disabled: !b.password }, "Copy password");
          cp.addEventListener("click", () => void copy(b.password ?? "", cp));
          return h(
            "li",
            { class: "pk" },
            h("span", { class: "dev" }, h("strong", { translate: b.title ? "no" : false }, b.title || "(untitled)"), h("span", { class: "sub", translate: "no" }, [b.username, hostOf(b.url)].filter(Boolean).join(" · "))),
            cp,
          );
        }),
      ),
      ...(rows.length ? [] : [h("p", { class: "muted" }, "This vault is empty.")]),
    );
    viewer.hidden = false;
  };

  const load = async () => {
    try {
      myCode.textContent = await client.myContactCode();
    } catch {
      myCode.textContent = "";
    }
    // #1811: offer this account's post-quantum key to the grantors that still seal to its old one
    await client.offerEmergencyUpgrades().catch(() => 0);
    const r = await guarded(() => client.emergencyAccess());
    if (!r) return;
    trusted.replaceChildren(
      ...r.trusted.map((e) =>
        row(
          e,
          true,
          e.state === "requested" ? act("Approve now", "ghost", () => client.approveEmergency(e.id), `Give ${e.email} access now, without waiting?`) : null,
          e.state !== "idle" ? act("Reject", "danger", () => client.rejectEmergency(e.id)) : null,
          act("Remove", "danger", () => client.removeEmergency(e.id), `Remove ${e.email} as a trusted contact?`),
        ),
      ),
    );
    if (!r.trusted.length) trusted.append(h("li", { class: "muted pk" }, "No trusted contacts."));
    // #1811 (PQ_SHARING.md §3.4): contacts that offered their post-quantum key; the key is checked against
    // the one you sealed to before (the upgrade tag), and only then is your vault key sealed to it
    const offered = r.trusted.filter((e) => e.upgrade_offered);
    if (offered.length) {
      const b = h("button", { type: "button", class: "primary" }, "Seal to their new keys");
      b.addEventListener("click", async () => {
        err.set("");
        reseal.replaceChildren();
        const done = busy(b, "Sealing…");
        try {
          const res = await guarded(() => client.resealEmergencyContacts());
          if (res) {
            const who = (ids: string[]) => ids.map((id) => r.trusted.find((e) => e.id === id)?.email ?? id).join(", ");
            reseal.replaceChildren(
              res.resealed.length ? h("p", { class: "notice", "data-testid": "reseal-done" }, `Sealed to the new key of ${who(res.resealed)}.`) : "",
              res.refused.length
                ? h("p", { class: "error", role: "alert", "data-testid": "reseal-refused" }, `The new key of ${who(res.refused)} could not be verified, so nothing was sealed to it. Ask them for a new contact code.`)
                : "",
              res.needCode.length
                ? h("p", { class: "notice", "data-testid": "reseal-need-code" }, `${who(res.needCode)} was named before keys could be checked. Ask them for a new contact code, remove them and add them again.`)
                : "",
            );
          }
        } catch (e) {
          err.set(explain(e));
        }
        done();
        await load();
      });
      resealBtn.replaceChildren(h("p", { class: "muted" }, "Some trusted contacts offered a post-quantum key. It is checked against the key you named them with before your vault key is sealed to it."), h("div", { class: "row end" }, b));
    } else resealBtn.replaceChildren();
    trustedBy.replaceChildren(
      ...r.trustedBy.map((e) =>
        row(
          e,
          false,
          e.state === "idle"
            ? act("Request access", "ghost", () => client.requestEmergency(e.id), `Ask for access to ${e.email}'s vault? They are told, and can reject it during the ${e.wait_days}-day wait.`)
            : null,
          e.state === "granted"
            ? h(
                "button",
                {
                  type: "button",
                  class: "primary",
                  onclick: async () => {
                    err.set("");
                    try {
                      await guarded(() => openVault(e));
                    } catch (x) {
                      err.set(explain(x));
                    }
                  },
                },
                "Open vault",
              )
            : null,
          act("Leave", "danger", () => client.removeEmergency(e.id), `Stop being ${e.email}'s trusted contact?`),
        ),
      ),
    );
    if (!r.trustedBy.length) trustedBy.append(h("li", { class: "muted pk" }, "Nobody has named you as a trusted contact."));
  };

  add.addEventListener("click", async () => {
    err.set("");
    const days = Number(wait.value);
    if (!code.value.trim()) return err.set("Paste the contact code your trusted contact gave you.");
    if (!Number.isInteger(days) || days < 1 || days > 90) return err.set("The waiting period is 1 to 90 days.");
    const done = busy(add, "Adding…");
    oldKey.hidden = true;
    // #1763: a v1 code (an app from before the post-quantum keys) still works; say so
    const v1 = !code.value.trim().startsWith("c2.");
    try {
      await guarded(() => client.addTrustedContact(code.value.trim(), access.value as EmergencyContact["access"], days));
      code.value = "";
      oldKey.hidden = !v1;
    } catch (e) {
      err.set(
        contactError(e, (x) =>
          x instanceof ApiError && x.status === 409
            ? x.message
            : x instanceof Error && /contact code|own trusted/.test(x.message)
              ? "That is not a valid contact code (or it is your own)."
              : explain(x),
        ),
      );
    }
    done();
    await load();
  });

  const el = h(
    "div",
    { class: "section", "data-testid": "emergency" },
    h("h2", {}, "Emergency access"),
    h(
      "p",
      { class: "muted" },
      "A trusted contact (another account on this server) can ask for your vault. If you do not reject the request within the waiting period, they get it. Your vault key is encrypted to their key on this device: the server cannot open it.",
    ),
    h("h3", {}, "Your contact code"),
    h("p", { class: "muted" }, "Give this to someone who wants to name you as their trusted contact."),
    myCode,
    h("div", { class: "row end" }, showQr, copyCode),
    myQr,
    h("h3", {}, "People you trust"),
    trusted,
    resealBtn,
    reseal,
    oldKey,
    field("Contact code", code),
    h("div", { class: "row" }, access, wait, h("span", { class: "muted" }, "days"), add),
    h("h3", {}, "People who trust you"),
    trustedBy,
    viewer,
    err,
  );
  return { el, load };
}

const scopeLabel = (s: McpScope) => (s === "read" ? "read only" : "aliases");

/** "expires …" / "expired" / "no expiry" (tokens made before lifetimes existed). */
function expiryText(t: McpTokenInfo): string {
  if (t.expires_at === null) return "no expiry";
  if (t.expires_at <= Date.now()) return "expired";
  return `expires ${new Date(t.expires_at).toLocaleDateString()}`;
}

export function mcpSection(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "mcp-tokens" });
  const name = h("input", { type: "text", name: "mcp-token-name", "aria-label": "Token name", placeholder: "Name, e.g. laptop agent", maxlength: "64" });
  // audit T-05: a lifetime (default 90 days) and a scope, and the master password again
  const days = h(
    "select",
    { name: "mcp-token-days", "aria-label": "How long the token works" },
    h("option", { value: "7" }, "7 days"),
    h("option", { value: "30" }, "30 days"),
    h("option", { value: "90", selected: true }, "90 days"),
    h("option", { value: "365" }, "1 year"),
  );
  const scope = h(
    "select",
    { name: "mcp-token-scope", "aria-label": "What the token may do" },
    h("option", { value: "alias" }, "Read and create aliases"),
    h("option", { value: "read" }, "Read only"),
  );
  const master = h("input", { type: "password", name: "mcp-master", autocomplete: "current-password" });
  const create = h("button", { type: "button", class: "ghost" }, "Create token");
  const shown = h("div", { hidden: true });
  // #4379: the hosted edition's apps connected by OAuth, below the tokens
  const apps = edition.mcpApps?.() ?? null;
  const load = async () => {
    if (apps) void apps.load();
    const r = await guarded(() => client.listMcpTokens());
    if (!r) return;
    list.replaceChildren(
      ...r.tokens.map((t) =>
        h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", {}, t.name),
            h("span", { class: "tag" }, scopeLabel(t.scope)),
            h(
              "span",
              { class: "sub" },
              [
                `created ${new Date(t.created_at).toLocaleString()}`,
                t.last_used_at ? `last used ${new Date(t.last_used_at).toLocaleString()}` : "never used",
                expiryText(t),
              ].join(" · "),
            ),
          ),
          h(
            "button",
            {
              type: "button",
              class: "danger",
              onclick: async () => {
                if (!confirm(`Revoke “${t.name}”? Agents using it stop working at once.`)) return;
                try {
                  await guarded(() => client.revokeMcpToken(t.id));
                } catch (e) {
                  err.set(explain(e));
                }
                await load();
              },
            },
            "Revoke",
          ),
        ),
      ),
    );
    if (!r.tokens.length) list.append(h("li", { class: "muted pk" }, "No tokens."));
  };
  create.addEventListener("click", async () => {
    err.set("");
    if (!name.value.trim()) return err.set("Give the token a name.");
    if (!master.value) return err.set("Enter your master password to create a token.");
    const done = busy(create, "Creating…");
    try {
      const r = await guarded(() => client.createMcpToken(name.value.trim(), state.email, master.value, { days: Number(days.value), scope: scope.value as McpScope }));
      done();
      if (!r) return;
      name.value = "";
      master.value = "";
      const cp = h("button", { type: "button", class: "ghost" }, "Copy");
      cp.addEventListener("click", () => void copy(r.token, cp));
      shown.replaceChildren(
        h("p", { class: "notice" }, "Copy this token now. It is not shown again: the server keeps only a hash of it."),
        h("code", { class: "recovery", "data-testid": "mcp-token" }, r.token),
        h("div", { class: "row end" }, cp),
      );
      shown.hidden = false;
      await load();
    } catch (e) {
      done();
      // #3363: by the server's word (a 403 is a wrong master password only for invalid credentials)
      err.set(explainMcpToken(e) ?? explain(e));
    }
  });
  const el = h(
    "div",
    { class: "section" },
    h("h2", {}, "AI agent access (remote MCP)"),
    h(
      "p",
      { class: "muted" },
      `An agent with a token can call ${location.origin}/mcp to list and create email aliases and read leak reports and vault counts. It can never read passwords, notes, titles or URLs: the server cannot decrypt them either.`,
    ),
    h(
      "p",
      { class: "muted", "data-testid": "mcp-remote-who" },
      edition.mcpConnectorNote?.() ?? "This URL is for AI apps that let you write a key (Bearer token) in their settings. It does not work in a browser's \"Add connector\" box.",
    ),
    h("p", { class: "muted" }, "A token stops working when its time is up. A read-only token cannot create aliases."),
    h("p", { class: "muted" }, "Changing the master password or using the recovery code removes every token: make them again afterwards."),
    list,
    field("Token name", name),
    h("div", { class: "row" }, days, scope),
    field("Master password", master),
    h("div", { class: "row end" }, create),
    shown,
    err,
    apps?.el ?? null,
  );
  return { el, load };
}
