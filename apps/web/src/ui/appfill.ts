// The Android app's autofill picker (監査 T-37): the vault opened at /fill to fill one sign-in form in
// another app or a browser (apps/android CapAutofillService.java, AutofillPickActivity.java).
//
// The app gives this page window.CAPFill (an androidx.webkit WebMessageListener that exists only in the
// vault's origin and answers only the top frame; answers come back as message events, JSON strings):
//   {id, op: "target"}  → {id, ok, web, app}: the form's web host, or the package of the app it is in
//   {id, op: "fill", username, password, url, match, domain}  → the app checks the item again and fills
//   {id, op: "cancel"}  → the app closes without filling
// Only logins saved for exactly that site are listed (the browser extension's rule, apps/extension
// src/site.ts, 監査 T-35): the exact host ("www." aside) unless the item says match = "domain"; an app
// through the item URL androidapp://<package>. Only the chosen login's user name and password leave
// the page; the app keeps no list of items.
import { type ItemBody, itemKind, registrableDomain, type VaultItem } from "@cap/core";
import { errorBox, h, show } from "./dom.ts";
import { t } from "../i18n/index.ts";
import { items } from "./state.ts";
import { route } from "./router.ts";
import { header } from "./screens.ts";

type Bridge = {
  postMessage(json: string): void;
  addEventListener(t: "message", f: (e: { data: unknown }) => void): void;
};
export interface FillTarget {
  web: string;
  app: string;
}

const loopback = (host: string) => host === "localhost" || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);

/** The host of a URL or bare host, lower case, without "www."; null for anything but http(s). */
export function fillHost(url: string | undefined | null): string | null {
  const s = (url ?? "").trim();
  if (!s) return null;
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(s) ? s : `https://${s}`);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return null;
  return host.startsWith("www.") && host.length > 4 ? host.slice(4) : host;
}

/** The registrable domain an item with match = "domain" covers (null for IP addresses and localhost). */
function domainOf(host: string): string | null {
  if (loopback(host) || /^[\d.]+$/.test(host) || host.startsWith("[")) return null;
  return registrableDomain(host);
}

/** True when a login may fill the form of `t`. */
export function fillMatches(body: ItemBody, t: FillTarget): boolean {
  const url = typeof body.url === "string" ? body.url.trim() : "";
  if (!url) return false;
  if (!t.web) return !!t.app && /^androidapp:\/\//i.test(url) && url.slice(13) === t.app;
  const page = fillHost(t.web);
  const item = fillHost(url);
  if (!page || !item) return false;
  if (page === item) return true;
  if (body.match !== "domain") return false;
  const d = domainOf(item);
  return !!d && d === domainOf(page);
}

function bridge(): Bridge | null {
  if (!/CAPSecurityAndroid\//.test(navigator.userAgent)) return null;
  const b = (window as unknown as { CAPFill?: Bridge }).CAPFill;
  return b && typeof b.postMessage === "function" ? b : null;
}

function asker(b: Bridge) {
  const waiting = new Map<string, (a: Record<string, unknown>) => void>();
  b.addEventListener("message", (e) => {
    let a: Record<string, unknown>;
    try {
      a = JSON.parse(String(e.data)) as Record<string, unknown>;
    } catch {
      return;
    }
    const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
    if (!done) return;
    waiting.delete(a.id as string);
    done(a);
  });
  return (m: Record<string, string>) =>
    new Promise<Record<string, unknown>>((resolve) => {
      const id = crypto.randomUUID();
      waiting.set(id, resolve);
      b.postMessage(JSON.stringify({ ...m, id }));
    });
}

let ask: ReturnType<typeof asker> | null = null;

async function renderFill() {
  const b = bridge();
  if (!b) return;
  ask ??= asker(b);
  const got = await ask({ op: "target" });
  const target: FillTarget = { web: typeof got.web === "string" ? got.web : "", app: typeof got.app === "string" ? got.app : "" };
  const where = target.web ? fillHost(target.web) ?? target.web : target.app;
  const err = errorBox();
  const found = [...items.values()]
    .filter((it): it is VaultItem & { body: ItemBody } => !it.deleted && !!it.body && itemKind(it.body) === "login" && !!(it.body.password || it.body.username))
    .filter((it) => fillMatches(it.body, target))
    .sort((x, y) => x.body.title.localeCompare(y.body.title));
  const list = h("ul", { class: "items", "data-testid": "fill-items" });
  for (const it of found) {
    const body = it.body;
    const btn = h(
      "button",
      { type: "button", class: "row", "data-testid": "fill-item" },
      h("strong", { translate: "no" }, body.title),
      body.username ? h("span", { class: "muted", translate: "no" }, ` ${body.username}`) : null,
    );
    btn.addEventListener("click", async () => {
      err.set("");
      const host = fillHost(body.url) ?? "";
      const r = await ask!({
        op: "fill",
        username: body.username ?? "",
        password: body.password ?? "",
        url: body.url ?? "",
        match: body.match === "domain" ? "domain" : "",
        domain: body.match === "domain" ? domainOf(host) ?? "" : "",
      });
      if (r.ok !== true) err.set(t(typeof r.error === "string" && r.error ? r.error : "This login could not be filled."));
    });
    list.append(h("li", {}, btn));
  }
  const cancel = h("button", { type: "button", class: "ghost", "data-testid": "fill-cancel", onclick: () => void ask!({ op: "cancel" }) }, "Cancel");
  show(
    header(),
    h(
      "section",
      { class: "card", "data-testid": "fill" },
      h("h1", {}, "Fill in"),
      h("p", { class: "muted" }, h("span", {}, "Logins saved for "), h("strong", { translate: "no", "data-testid": "fill-site" }, where)),
      found.length ? list : h("p", { "data-testid": "fill-none" }, "No login in your vault is saved for this site."),
      err,
      h("p", {}, cancel),
    ),
  );
}

// only inside the Android app's autofill picker (the bridge exists there alone)
if (bridge()) route(/^\/fill$/, () => renderFill());
