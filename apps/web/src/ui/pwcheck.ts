// ---------- password check: leaked (HIBP k-anonymity), reused, weak (core/audit.ts) ----------
// The browser asks api.pwnedpasswords.com directly with the first 5 characters
// of each password's SHA-1 (the only outside request the CSP allows); the
// server never relays it. A failed lookup shows "unknown", never "no problems".

import { auditLabel, auditPasswords, type AuditRow, type ItemBody, itemKey } from "@cap/core";
import { CLIPBOARD_CLEAR_MS } from "../config.ts";
import { h, show } from "./dom.ts";
import { items } from "./state.ts";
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
  );
  const byKey = new Map([...items.values()].filter((it) => it.body).map((it) => [itemKey(it), it]));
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

let clipTimer: ReturnType<typeof setTimeout> | undefined;
export async function copy(text: string, btn: HTMLButtonElement) {
  try {
    await navigator.clipboard.writeText(text);
    const old = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = old), 1500);
    clearTimeout(clipTimer);
    clipTimer = setTimeout(() => void navigator.clipboard.writeText("").catch(() => {}), CLIPBOARD_CLEAR_MS);
  } catch {
    btn.textContent = "Copy failed";
  }
}
