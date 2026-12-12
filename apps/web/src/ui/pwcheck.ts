// ---------- password check: leaked (HIBP k-anonymity), reused, weak (core/audit.ts) ----------
// The browser asks api.pwnedpasswords.com directly with the first 5 characters
// of each password's SHA-1 (the only outside request the CSP allows); the
// server never relays it. A failed lookup shows "unknown", never "no problems".

import type { VaultItem } from "@cap/core";
import { auditLabel, auditPasswords, type AuditRow, type ItemBody, itemKey, PASSKEY_SITES_CREDIT, passkeyOffers } from "@cap/core";
import { copySecret } from "./clip.ts";
import { h, show } from "./dom.ts";
import { client, items } from "./state.ts";
import { header, hostOf, renderList } from "./screens.ts";
import { renderEdit } from "./attachments.ts";
import { at } from "./router.ts";
import { navOn } from "./shell.ts";

export async function renderAudit() {
  navOn("check");
  at("/check");
  const list = h("ul", { class: "items", "data-testid": "audit" });
  const summary = h("p", { "data-testid": "audit-summary" }, "Checking…");
  const again = h("button", { type: "button", onclick: () => void renderAudit() }, "Check again");
  // #1671: items that still sign in with a password on a site that takes passkeys (matched here, on the device)
  const pkList = h("ul", { class: "items", "data-testid": "passkey-offers" });
  const pkSummary = h("p", { class: "muted", "data-testid": "passkey-offers-summary" }, "Checking…");
  const credit = h(
    "p",
    { class: "muted", "data-testid": "passkey-credit" },
    h("a", { href: PASSKEY_SITES_CREDIT.url, target: "_blank", rel: "noopener noreferrer" }, PASSKEY_SITES_CREDIT.text),
    " (",
    h("a", { href: PASSKEY_SITES_CREDIT.licenseUrl, target: "_blank", rel: "noopener noreferrer" }, PASSKEY_SITES_CREDIT.license),
    ")",
  );
  const pkSection = h(
    "section",
    { class: "card wide", "data-testid": "passkey-section" },
    h("h2", {}, "Can switch to a passkey"),
    h("p", { class: "muted" }, "These sites accept passkeys, but your item still uses a password. A passkey cannot be phished or leaked from the site. The list of sites is downloaded whole; your items are compared with it on this device only."),
    pkSummary,
    pkList,
    credit,
  );
  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back")),
    h(
      "section",
      { class: "card wide" },
      h("h2", {}, "Password check"),
      h("p", { class: "muted" }, "Leaked passwords are looked up at Have I Been Pwned by the first 5 characters of their SHA-1 hash only."),
      summary,
      list,
      again,
    ),
    pkSection,
  );
  const byKey = new Map([...items.values()].filter((it) => it.body).map((it) => [itemKey(it), it]));
  void showPasskeyOffers(byKey, pkSummary, pkList);
  const rows = await auditPasswords(
    [...byKey].map(([k, it]) => ({ id: k, title: String((it.body as ItemBody).title || "(untitled)"), password: (it.body as ItemBody).password })),
    (input, init) => fetch(input, init),
  );
  const n = (f: (r: AuditRow) => boolean) => rows.filter(f).length;
  const leaked = n((r) => r.leaked.status === "leaked");
  const unknown = n((r) => r.leaked.status === "unknown");
  const reused = n((r) => r.reusedWith.length > 0);
  const weak = n((r) => r.weak);
  summary.textContent = !rows.length
    ? "No items with a password."
    : [`${rows.length} passwords`, `${leaked} leaked`, `${reused} reused`, `${weak} weak`, unknown ? `${unknown} not checked for leaks (lookup failed)` : ""]
        .filter(Boolean)
        .join(" · ");
  list.replaceChildren(
    ...rows.map((r) => {
      const it = byKey.get(r.id)!;
      const labels = auditLabel(r);
      return h(
        "li",
        {},
        h(
          "button",
          { type: "button", class: "item", onclick: () => renderEdit(it) },
          h("span", { class: "title", translate: r.title !== "(untitled)" ? "no" : false }, r.title),
          h("span", { class: "sub", translate: "no" }, [(it.body as ItemBody).username, hostOf((it.body as ItemBody).url)].filter(Boolean).join(" · ")),
          ...labels.map((l) =>
            h("span", { class: l.startsWith("leaked") ? "tag leak" : l === "no problems found" ? "tag ok" : "tag" }, l),
          ),
        ),
      );
    }),
  );
}

export async function copy(text: string, btn: HTMLButtonElement) {
  try {
    await copySecret(text);
    const old = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = old), 1500);
  } catch {
    btn.textContent = "Copy failed";
  }
}

async function showPasskeyOffers(byKey: Map<string, VaultItem>, summary: HTMLElement, list: HTMLElement) {
  let sites;
  try {
    sites = (await client.passkeySites()).sites;
  } catch {
    summary.textContent = "The list of sites could not be loaded. Try again later.";
    return;
  }
  const offers = passkeyOffers(
    [...byKey].map(([k, it]) => {
      const b = it.body as ItemBody;
      return { id: k, title: String(b.title || "(untitled)"), url: typeof b.url === "string" ? b.url : "", password: typeof b.password === "string" ? b.password : "", hasPasskey: !!b.passkey };
    }),
    sites,
  );
  summary.textContent = offers.length ? offers.length === 1 ? "1 item can use a passkey instead of the password." : `${offers.length} items can use a passkey instead of the password.` : "No item found that could switch to a passkey.";
  list.replaceChildren(
    ...offers.map((o) => {
      const it = byKey.get(o.id)!;
      return h(
        "li",
        {},
        h(
          "button",
          { type: "button", class: "item", onclick: () => renderEdit(it) },
          h("span", { class: "title", translate: o.title !== "(untitled)" ? "no" : false }, o.title),
          h("span", { class: "sub", translate: "no" }, o.domain),
          h("span", { class: "tag" }, o.login ? "Passkey sign-in" : "Passkey as second step"),
        ),
        o.doc ? h("a", { href: o.doc, target: "_blank", rel: "noopener noreferrer" }, "How to add a passkey on this site") : "",
      );
    }),
  );
}
