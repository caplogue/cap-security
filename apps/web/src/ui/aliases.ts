// ---------- email aliases (v0.3) and leak flags (v0.4) ----------
// The server knows alias addresses and sender domains only. Which item an
// alias belongs to is stored here, inside the encrypted item (alias, alias_nonce),
// so the leak check against the real site runs in the browser.

import { ApiError, classifySenders, type ItemBody, itemKey, siteOf, type VaultItem } from "@cap/core";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, items } from "./state.ts";
import { load, lockVault } from "./autolock.ts";
import { guarded, refresh } from "./install.ts";
import { header, hostOf, renderList } from "./screens.ts";
import { copy } from "./pwcheck.ts";
import { edition } from "../edition.ts";

const VERDICT_LABEL: Record<string, string> = {
  leak: "Leak",
  possible_leak: "Possible leak",
  unverified: "Unverified sender",
  expected: "Expected",
  unknown: "Unknown",
};

function itemForAlias(address: string): VaultItem | undefined {
  return [...items.values()].find((it) => (it.body as ItemBody | null)?.alias === address);
}

/** Items with a website and no alias yet, for the "create for item" / "link" pickers. */
function itemsWithoutAlias(): VaultItem[] {
  return [...items.values()]
    .filter((it) => it.body && !(it.body as ItemBody).alias && siteOf((it.body as ItemBody).url))
    .sort((a, b) => String((a.body as ItemBody).title).localeCompare(String((b.body as ItemBody).title)));
}

function itemPicker(): HTMLSelectElement {
  const sel = h("select", { "aria-label": "Item" });
  const choices = itemsWithoutAlias();
  sel.append(h("option", { value: "" }, choices.length ? "Choose an item…" : "No items with a website and no alias"));
  for (const it of choices) {
    const b = it.body as ItemBody;
    sel.append(h("option", { value: itemKey(it), translate: "no" }, `${b.title || "(untitled)"} · ${hostOf(b.url)}`));
  }
  sel.disabled = !choices.length;
  return sel;
}

/** Writes alias + nonce into the item and saves it (the only place the alias↔site link exists). */
async function attachAlias(it: VaultItem, address: string, nonce: string | null) {
  const body: ItemBody = { ...(it.body as ItemBody), alias: address };
  if (nonce) body.alias_nonce = nonce;
  const rev = await guarded(() => client.putItem(it.id, it.revision, body, it.vault_id));
  if (rev === undefined) return;
  items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
  await guarded(refresh);
}

export async function renderAliases(notice = "") {
  const err = errorBox();
  const settings = await guarded(() => client.aliasSettings());
  if (!settings) return;

  const dest = h("input", {
    type: "email",
    name: "alias-destination",
    autocomplete: "email",
    value: settings.destination ?? "",
    placeholder: "you@example.com",
  });
  const saveDest = h("button", { type: "button", class: "ghost" }, "Save");
  const destMsg = h("p", { class: "muted", role: "status" });
  // Relay mode (the server re-sends alias mail itself): the address is confirmed by a mailed link.
  const resend = h("button", { type: "button", class: "ghost" }, "Send the link again");
  const resendRow = h("p", {}, resend);
  const destState = h("p", { class: "muted", "data-testid": "alias-dest-state" });
  const showState = (verified: boolean | null | undefined, hasDest: boolean, sent: boolean) => {
    resendRow.hidden = !settings.relay || !hasDest || !!verified;
    destState.textContent = !settings.relay || !hasDest
      ? ""
      : verified
        ? "Confirmed. Alias mail is delivered to this address."
        : sent
          ? "We sent a confirmation link to this address. Open it and press the button; until then, mail to your aliases is not delivered."
          : "Not confirmed yet. Send the link and open it; until then, mail to your aliases is not delivered.";
  };
  showState(settings.destination_verified, !!settings.destination, !!settings.link_sent_at);
  resend.addEventListener("click", async () => {
    err.set("");
    try {
      await guarded(() => client.resendAliasLink());
      showState(false, true, true);
    } catch (e) {
      err.set(e instanceof ApiError && e.status === 429 ? "Wait a minute before sending another link." : explain(e));
    }
  });
  saveDest.addEventListener("click", async () => {
    err.set("");
    try {
      const r = await guarded(() => client.setAliasDestination(dest.value.trim()));
      if (!r) return;
      if (settings.relay) {
        const same = dest.value.trim().toLowerCase() === (settings.destination ?? "");
        if (!same) {
          settings.destination = dest.value.trim().toLowerCase() || null;
          showState(false, !!settings.destination, r.link === "sent");
        }
        destMsg.textContent = r.link === "failed" ? "Saved, but the confirmation link could not be sent. Try again in a minute." : "Saved.";
      } else {
        destMsg.textContent = `Saved. Mail only arrives once this address is verified as a destination in Email Routing. Forwarded mail can land in spam: add a filter for "${settings.domain}" in that mailbox that never sends it to spam.`;
      }
    } catch (e) {
      err.set(e instanceof ApiError && e.status === 400 ? "Enter a valid address that is not on the alias domain." : explain(e));
    }
  });

  const picker = itemPicker();
  // The user's own domains (hosted edition only).
  const planInfo = await client.planInfo().catch(() => null);
  const own = await edition.ownDomains(planInfo);
  const activeOwn = own?.active ?? [];
  const domainSel = activeOwn.length
    ? h(
        "select",
        { name: "alias-domain", "aria-label": "Alias domain" },
        ...(settings.enabled ? [h("option", { value: "" }, settings.domain)] : []),
        ...activeOwn.map((d) => h("option", { value: d.domain }, d.domain)),
      )
    : null;
  const create = h("button", { type: "button", class: "primary" }, "Create alias for item");
  create.addEventListener("click", async () => {
    err.set("");
    const it = items.get(picker.value);
    if (!it) return err.set("Choose an item first.");
    const done = busy(create, "Creating…");
    try {
      const r = await guarded(() => client.createAlias((it.body as ItemBody).url, domainSel?.value || null));
      if (!r) return;
      await attachAlias(it, r.address, r.alias_nonce);
      await renderAliases(`Created ${r.address} for “${(it.body as ItemBody).title}”.`);
    } catch (e) {
      done();
      err.set(explain(e));
    }
  });

  const list = h("ul", { class: "items", "data-testid": "aliases" });
  const load = async () => {
    const r = await guarded(() => client.listAliases());
    if (!r) return;
    list.replaceChildren(
      ...r.aliases.map((a) => {
        const it = itemForAlias(a.address);
        const b = it?.body as ItemBody | undefined;
        // Checked against the real site, which only this browser knows.
        const report = classifySenders(b?.url ?? null, a.senders);
        const flagged = report.findings.filter((f) => f.verdict === "leak" || f.verdict === "possible_leak");
        const toggle = h("button", { type: "button", class: a.disabled_at ? "ghost" : "danger" }, a.disabled_at ? "Enable" : "Disable");
        toggle.addEventListener("click", async () => {
          if (!a.disabled_at && !confirm(`Disable ${a.address}? Mail to it will be rejected.`)) return;
          try {
            await guarded(() => client.setAliasDisabled(a.id, !a.disabled_at));
          } catch (e) {
            err.set(explain(e));
          }
          await load();
        });
        const cp = h("button", { type: "button", class: "ghost" }, "Copy");
        cp.addEventListener("click", () => void copy(a.address, cp));
        let link: HTMLElement | null = null;
        if (!it) {
          const sel = itemPicker();
          const go = h("button", { type: "button", class: "ghost" }, "Link to item");
          go.addEventListener("click", async () => {
            const target = items.get(sel.value);
            if (!target) return err.set("Choose an item to link this alias to.");
            try {
              // An alias created elsewhere (e.g. by an AI agent) has no commitment yet: bind it once.
              let nonce: string | null = null;
              if (!a.bound) {
                const n = await guarded(() => client.bindAlias(a.id, a.address, (target.body as ItemBody).url!));
                if (!n) return;
                nonce = n;
              }
              await attachAlias(target, a.address, nonce);
              await renderAliases();
            } catch (e) {
              err.set(e instanceof ApiError && e.status === 409 ? "This alias is already bound to a site." : explain(e));
            }
          });
          link = h("span", { class: "btns" }, sel, go);
        }
        return h(
          "li",
          { class: "pk" },
          h(
            "span",
            { class: "dev" },
            h("strong", { translate: "no" }, a.address),
            a.disabled_at ? h("span", { class: "tag" }, "Disabled") : null,
            ...flagged.map((f) =>
              h("span", { class: f.verdict === "leak" ? "tag leak" : "tag" }, `${VERDICT_LABEL[f.verdict]}: ${f.domain}`),
            ),
            h(
              "span",
              { class: "sub" },
              [
                b ? `For ${b.title || "(untitled)"}` : a.bound ? "Linked item not found" : "Not linked to an item",
                `${a.messages} message${a.messages === 1 ? "" : "s"}`,
                a.last_message_at ? `last ${new Date(a.last_message_at).toLocaleString()}` : "",
                a.senders.length ? `from ${a.senders.map((s) => s.domain).join(", ")}` : "",
              ]
                .filter(Boolean)
                .join(" · "),
            ),
            link,
          ),
          h("span", { class: "btns" }, cp, toggle),
        );
      }),
    );
    if (!r.aliases.length) list.append(h("li", { class: "muted pk" }, "No aliases yet."));
  };

  show(
    header(
      h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back"),
      h("button", { type: "button", class: "ghost", onclick: () => lockVault() }, "Lock"),
    ),
    h(
      "section",
      { class: "card wide" },
      h("h1", {}, "Email aliases"),
      notice ? h("p", { class: "notice", role: "status" }, notice) : null,
      h(
        "p",
        { class: "muted" },
        `Give each site its own address on ${settings.domain}. Mail is forwarded to you. If a site's alias starts getting authenticated mail from another company, the address was passed on.`,
      ),
      field("Forward to", dest, saveDest),
      destMsg,
      destState,
      resendRow,
      h("div", { class: "row" }, picker, domainSel, create),
      err,
      h("div", { class: "section" }, h("h2", {}, "Your aliases"), list),
      own?.section(),
    ),
  );
  await load();
}
