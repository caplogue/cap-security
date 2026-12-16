// Which saved login belongs to a form's site, for the phone apps (no screen here, so the AutoFill pages
// that load before screens.ts can use it): the browser extension's rule (apps/extension src/site.ts,
// 監査 T-35) — the exact host ("www." aside) unless the item says match = "domain"; an Android app
// through the item URL androidapp://<package>.
import { type ItemBody, registrableDomain } from "@cap/core";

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
export function domainOf(host: string): string | null {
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

