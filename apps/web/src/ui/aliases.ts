// ---------- email aliases (v0.3) and leak flags (v0.4) ----------
// The server knows alias addresses and sender domains only. Which item an
// alias belongs to is stored here, inside the encrypted item (alias, alias_nonce),
// so the leak check against the real site runs in the browser.

import { ApiError, classifySenders, type ItemBody, itemKey, siteOf, type VaultItem } from "@cap/core";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, items } from "./state.ts";
import { load } from "./autolock.ts";
import { guarded, refresh } from "./install.ts";
import { header, hostOf, renderList } from "./screens.ts";
import { copy } from "./pwcheck.ts";
import { edition } from "../edition.ts";
import { at, go, replaceAt } from "./router.ts";
import { navOn } from "./shell.ts";

export type AliasPage = "list" | "settings";
const ALIAS_PATH: Record<AliasPage, string> = { list: "/aliases", settings: "/aliases/settings" };

// The domain new aliases go on, chosen on the settings page (this device).
const DOMAIN_KEY = "cap.aliasDomain";
const WAY_KEY = "cap.domainWay";

/**
 * Makes an alias for a site being signed up to (the item editor's Generate button).
 * "setup" = the settings an alias needs are not done yet: a forwarding address, and on a server
 * that takes the user's own domains, an active domain of theirs.
 */
export async function generateAlias(siteUrl: string): Promise<{ address: string; nonce: string | null } | "setup" | null> {
  // The settings and the user's own domains are read at the same time (each is a round trip).
  const [got, own] = await Promise.all([
    guarded(() => client.aliasSettingsOrNull()),
    client
      .planInfo()
      .catch(() => null)
      .then((p) => edition.ownDomains(p)),
  ]);
  if (got === undefined) return null;
  if (!got?.destination || (got.relay && !got.destination_verified)) return "setup";
  let domain: string | null = null;
  if (own) {
    if (!own.active.length) return "setup";
    const saved = localStorage.getItem(DOMAIN_KEY) ?? "";
    domain = own.active.some((d) => d.domain === saved) ? saved : own.active[0].domain;
  } else if (!got.domain) return "setup";
  const r = await guarded(() => client.createAlias(siteUrl, domain));
  return r ? { address: r.address, nonce: r.alias_nonce } : null;
}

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
  sel.append(h("option", { value: "" }, choices.length ? "Choose an item…" : "No items to link"));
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

/** The alias pages: your aliases, and the settings an alias needs (your domain, where mail goes). */
export async function renderAliases(notice = "", page: AliasPage = "list") {
  navOn(`aliases/${page}`);
  if (location.pathname !== ALIAS_PATH[page]) at(ALIAS_PATH[page]); // keeps ?next=

  const err = errorBox();
  const got = await guarded(() => client.aliasSettingsOrNull());
  if (got === undefined) return;
  const settings = got ?? { enabled: false, domain: "", destination: null, relay: false };
  const planInfo = await client.planInfo().catch(() => null);
  // A plan without aliases (a free account where plans are sold) gets the paid features' page instead.
  if (planInfo?.cloud && planInfo.limits.relayAliases === 0 && edition.premiumPage) {
    replaceAt("/premium");
    return edition.premiumPage();
  }

  const dest = h("input", {
    type: "email",
    name: "alias-destination",
    autocomplete: "email",
    value: settings.destination ?? "",
    placeholder: "you@example.com",
  });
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
  const saveDestination = async (): Promise<boolean> => {
    try {
      const r = await guarded(() => client.setAliasDestination(dest.value.trim()));
      if (!r) return false;
      if (settings.relay) {
        settings.destination = dest.value.trim().toLowerCase() || null;
        showState(false, !!settings.destination, r.link === "sent");
        destMsg.textContent = r.link === "failed" ? "Saved, but the confirmation link could not be sent. Try again in a minute." : "";
      } else {
        destMsg.textContent = `Saved. Mail only arrives once this address is verified as a destination in Email Routing. Forwarded mail can land in spam: add a filter for "${settings.domain}" in that mailbox that never sends it to spam.`;
      }
      return true;
    } catch (e) {
      err.set(e instanceof ApiError && e.status === 400 ? "Enter a valid address that is not on the alias domain." : explain(e));
      return false;
    }
  };

  // ---- settings: the domain aliases go on (a server that takes the user's own) and where mail goes ----
  const own = page === "settings" ? await edition.ownDomains(planInfo) : null;
  let domainPart: HTMLElement | null = null;
  let domainSel: HTMLSelectElement | null = null;
  if (own) {
    const ways = own.ways();
    let way: "ns" | "txt" = own.way ?? (localStorage.getItem(WAY_KEY) === "txt" && ways.txt ? "txt" : "ns");
    if (!ways.ns) way = "txt";
    if (!ways.txt) way = "ns";
    const pane = h("div", { class: "way-pane" });
    const cards: HTMLElement[] = [];
    const choice = (k: "ns" | "txt", title: string, lead: string) => {
      const radio = h("input", { type: "radio", name: "domain-way", value: k, checked: way === k }) as HTMLInputElement;
      const card = h("div", { class: "choice", "data-testid": `domain-way-${k}` }, h("label", { class: "choice-head" }, radio, h("span", {}, h("strong", {}, title), h("span", { class: "muted" }, lead))));
      const pick = () => {
        way = k;
        radio.checked = true;
        localStorage.setItem(WAY_KEY, k);
        for (const c of cards) c.classList.toggle("on", c === card);
        pane.replaceChildren((k === "ns" ? ways.ns : ways.txt)!);
      };
      radio.addEventListener("change", pick);
      cards.push(card);
      return { card, pick };
    };
    const ns = ways.ns ? choice("ns", "Name servers", "Point the domain's name servers to CAP SECURITY. For a domain that has no other mail.") : null;
    const txt = ways.txt ? choice("txt", "TXT record", "Keep your current mail service. Add one TXT record and forward the domain's mail to CAP SECURITY.") : null;
    (way === "txt" ? txt : ns)!.pick();
    if (own.active.length > 1) {
      const saved = localStorage.getItem(DOMAIN_KEY) ?? "";
      domainSel = h("select", { name: "alias-domain", "aria-label": "Domain for new aliases" }, ...own.active.map((d) => h("option", { value: d.domain, selected: d.domain === saved }, d.domain))) as HTMLSelectElement;
    }
    domainPart = h(
      "div",
      { "data-testid": "own-domains" },
      h("p", { class: "notice", "data-testid": "domain-required" }, "Email aliases need your own domain."),
      h("h2", {}, "How do you connect your domain?"),
      h("div", { class: "choices", role: "radiogroup", "aria-label": "How do you connect your domain?" }, ...cards),
      pane,
      domainSel ? field("Domain for new aliases", domainSel) : null,
    );
  }

  const save = h("button", { type: "button", class: "primary", "data-testid": "alias-settings-save" }, "Save");
  save.addEventListener("click", async () => {
    err.set("");
    if (!dest.value.trim()) return err.set("Enter the address to forward to.");
    const done = busy(save, "Saving…");
    if (dest.value.trim().toLowerCase() !== (settings.destination ?? "") && !(await saveDestination())) return done();
    if (domainSel) localStorage.setItem(DOMAIN_KEY, domainSel.value);
    done();
    const next = new URLSearchParams(location.search).get("next");
    if (next && next.startsWith("/") && !next.startsWith("//") && (!own || own.active.length)) return go(next);
    await renderAliases("Saved.", "settings");
  });
  const settingsForm = h(
    "div",
    {},
    domainPart,
    h("h2", {}, "Forward to"),
    field("Your email address", dest),
    destMsg,
    destState,
    resendRow,
    err,
    h("div", { class: "row end" }, save),
  );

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
        // An own alias is delivered by the user's mail service: we cannot reject its mail, only forget it.
        const toggle = h("button", { type: "button", class: a.disabled_at ? "ghost" : "danger" }, a.disabled_at ? "Enable" : a.kind === "own" ? "Hide" : "Disable");
        toggle.addEventListener("click", async () => {
          if (!a.disabled_at && !confirm(a.kind === "own" ? `Hide ${a.address}? Your mail service still delivers it; filter it there to stop it.` : `Disable ${a.address}? Mail to it will be rejected.`)) return;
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
              await renderAliases("", "list");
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
            a.kind === "own" ? h("span", { class: "tag ok" }, "Own mail") : null,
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

  const TITLE: Record<AliasPage, string> = { list: "Your aliases", settings: "Alias settings" };
  show(
    header(
      h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back"),
    ),
    h(
      "section",
      { class: "card wide" },
      h("h1", {}, TITLE[page]),
      notice ? h("p", { class: "notice", role: "status" }, notice) : null,
      page === "list" ? h("div", {}, err, list) : null,
      page === "settings" ? settingsForm : null,
    ),
  );
  if (page === "list") await load();
}
