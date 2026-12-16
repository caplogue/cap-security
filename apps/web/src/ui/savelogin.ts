// #2187 / #2188: "save this login?" in the phone apps after a sign-in was sent elsewhere (Android: the
// autofill service's save request, apps/web src/ui/appsave.ts; iOS 26.2+: the AutoFill extension's save
// request, src/cloud/autofill.ts). The extension's rule (apps/extension src/save-offer.ts): the same site
// (sitematch.ts) and the same user name (case and spaces aside) in a vault this account may change is an
// update of that login's password, the same password asks nothing, anything else is a new login in the
// personal vault. Nothing is written without a tap on Save / Update on this screen, after the vault was
// unlocked. No screens.ts here: the iOS page loads before it may run, so the caller gives its header.
import { type ItemBody, itemKey, itemKind, newId, type VaultItem } from "@cap/core";
import { errorBox, h, show } from "./dom.ts";
import { t } from "../i18n/index.ts";
import { client, items } from "./state.ts";
import { fillHost, fillMatches, type FillTarget } from "./sitematch.ts";

export interface SaveTarget extends FillTarget {
  /** "http" only for a page on this phone itself; otherwise https */
  scheme: string;
  /** a name for a new login from an app (its display name) */
  label: string;
  username: string;
  password: string;
}

const norm = (s: unknown) => (typeof s === "string" ? s.trim().toLowerCase() : "");

/** The saved login this sign-in belongs to: same site and same user name, in a vault this account may change. */
export function existingFor(all: Iterable<VaultItem>, s: SaveTarget, writable: (it: VaultItem) => boolean): (VaultItem & { body: ItemBody }) | null {
  for (const it of all) {
    if (it.deleted || !it.body || itemKind(it.body) !== "login" || !writable(it)) continue;
    if (!fillMatches(it.body, s)) continue;
    if (norm(it.body.username) === norm(s.username)) return it as VaultItem & { body: ItemBody };
  }
  return null;
}

/** The new login's body: the page's address (https unless it is http on this phone), or androidapp://<package>. */
export function newLoginBody(s: SaveTarget): ItemBody | null {
  if (!s.password) return null;
  let body: ItemBody;
  if (s.web) {
    const host = s.web.toLowerCase().replace(/\.$/, "");
    const shown = fillHost(host);
    if (!shown || !/^[a-z0-9.-]+$|^\[[0-9a-f:]+\]$/.test(host)) return null;
    body = { title: shown, url: `${s.scheme === "http" ? "http" : "https"}://${host}`, password: s.password };
  } else if (/^[A-Za-z]\w*(\.[A-Za-z]\w*)+$/.test(s.app)) {
    body = { title: s.label || s.app, url: `androidapp://${s.app}`, password: s.password };
  } else return null;
  if (s.username.trim()) body.username = s.username.trim();
  return body;
}

/** A vault this account may change (not read-only, not emergency access). */
const writable = (it: VaultItem) => {
  const v = client.vaults().find((x) => x.id === it.vault_id);
  return !!v && v.kind !== "emergency" && v.role !== "read";
};

/**
 * Draws the question for one sent sign-in. `saved(updated)` is called after the vault has it, `cancel()`
 * when the person declines or there is nothing to ask; both close the app's screen.
 */
export function renderSaveLogin(s: SaveTarget, header: () => HTMLElement, saved: (updated: boolean) => unknown, cancel: () => unknown) {
  const fresh = newLoginBody(s);
  if (!fresh) return void cancel();
  const it = existingFor(items.values(), s, writable);
  const where = s.web ? fillHost(s.web) ?? s.web : s.label || s.app;
  const card = (title: string, ...rest: (HTMLElement | null)[]) =>
    show(header(), h("section", { class: "card", "data-testid": "save" }, h("h1", {}, title), h("p", { class: "muted" }, h("strong", { translate: "no", "data-testid": "save-site" }, where)), ...rest));
  const user = h("p", { translate: "no", "data-testid": "save-user" }, s.username || "—");
  if (it && it.body.password === s.password) {
    card("This login is already saved.", user, h("p", { "data-testid": "save-same" }, "Your vault has this login with this password."), h("p", {}, h("button", { type: "button", class: "primary", "data-testid": "save-cancel", onclick: () => void cancel() }, "Close")));
    return;
  }
  const err = errorBox();
  const save = h("button", { type: "button", class: "primary", "data-testid": "save-save" }, it ? "Update" : "Save");
  let busy = false;
  save.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    err.set("");
    try {
      if (it) {
        const body: ItemBody = { ...it.body, password: s.password };
        const rev = await client.putItem(it.id, it.revision, body, it.vault_id);
        items.set(itemKey(it), { ...it, revision: rev, updated_at: Date.now(), body });
      } else {
        const id = newId();
        const vaultId = client.personalVaultId!;
        const rev = await client.putItem(id, 0, fresh, vaultId);
        const made: VaultItem = { vault_id: vaultId, id, revision: rev, deleted: false, updated_at: Date.now(), body: fresh };
        items.set(itemKey(made), made);
      }
      await saved(!!it);
    } catch {
      err.set(t("The login could not be saved."));
    } finally {
      busy = false;
    }
  });
  card(
    it ? "Update the saved password?" : "Save this login?",
    user,
    it ? h("p", { class: "muted", "data-testid": "save-update" }, h("span", {}, "Saved as "), h("strong", { translate: "no" }, it.body.title)) : null,
    err,
    h("p", {}, save, " ", h("button", { type: "button", class: "ghost", "data-testid": "save-cancel", onclick: () => void cancel() }, "Not now")),
  );
}
