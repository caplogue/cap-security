// ---------- an app older than the server serves (MASVS-CODE-2, #1518) ----------
// The phone apps carry this code inside them, so a fix reaches a phone only with a new app. The server
// says in /api/health when this app is older than it serves (apps/server/src/appversion.ts) and answers
// every other call with 426: the vault does not open, this page says to update instead.

import { h, show } from "./dom.ts";
import { header } from "./screens.ts";
import { translateTree } from "../i18n/index.ts";

export interface UpdateNeeded {
  platform: "android" | "ios";
  version: string;
  min: string;
  store: string;
}

/** The "update" part of /api/health, when it is well formed. */
export function updateFrom(v: unknown): UpdateNeeded | null {
  const u = v as Partial<UpdateNeeded> | null | undefined;
  if (!u || (u.platform !== "android" && u.platform !== "ios") || typeof u.version !== "string" || typeof u.min !== "string") return null;
  const store = typeof u.store === "string" && /^https:\/\/(play\.google\.com|apps\.apple\.com)\//.test(u.store) ? u.store : "";
  return { platform: u.platform, version: u.version, min: u.min, store };
}

export function renderUpdateRequired(u: UpdateNeeded) {
  const where = u.platform === "android" ? "Google Play" : "the App Store";
  const card = h(
    "div",
    { class: "card", "data-testid": "update-required", "data-min": u.min },
    h("h1", {}, "Update the app to open your vault"),
    h("p", {}, "This version of the app is no longer supported: newer versions fix security problems in it. Your vault and its items are safe on the server."),
    h("p", {}, u.platform === "android" ? "Update CAP SECURITY from Google Play, then open the app again." : "Update CAP SECURITY from the App Store, then open the app again."),
    h("p", { class: "muted" }, `${u.version} → ${u.min}+`),
    u.store ? h("a", { class: "button", href: u.store, "data-testid": "update-store" }, `Open ${where}`) : null,
  );
  translateTree(card);
  show(header(), card);
}
