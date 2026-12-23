// Which items belong to a page, and which frame of a tab may receive a fill.
// Pure functions, no browser APIs: tested in test/site.test.ts.
//
// 監査 T-35: the unit of trust is the exact host by default (`www.` aside:
// `www.example.com` and `example.com` are the same site), so `login.example.com`
// and `shop.example.com` do not share credentials. An item may opt in to the
// registrable domain ("eTLD+1", core's leak.ts) with body.match = "domain": then
// `login.example.com` and `www.example.com` share it. Either way
// `example.com.evil.test`, `examp1e.com` or `example-login.com` never match
// `example.com`, and hosting platforms where every subdomain has a different
// owner (`*.github.io`, `*.pages.dev`, ...) are public suffixes in leak.ts.
import { registrableDomain } from "@cap/core";

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function isLoopback(host: string): boolean {
  return host === "localhost" || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);
}

/**
 * The matching key of a page URL or an item URL: its registrable domain, or
 * the exact host for IP addresses and `localhost` (an IP has no registrable
 * domain; `10.0.0.1` and `10.0.0.2` are different machines). Bare hosts
 * (`example.com`) are accepted for item URLs. Null for anything that is not
 * http(s) or has no usable host.
 */
export function siteKey(url: string | null | undefined): string | null {
  if (!url) return null;
  const s = url.trim();
  if (!s) return null;
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(s) ? s : `https://${s}`);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  const host = u.hostname.toLowerCase();
  if (!host) return null;
  if (isLoopback(host) || IPV4_RE.test(host) || host.startsWith("[")) return host;
  return registrableDomain(host);
}

/** How an item is matched to pages: its exact host (default) or its whole registrable domain. */
export type MatchMode = "host" | "domain";
export const matchModeOf = (body: { match?: unknown } | null | undefined): MatchMode => (body?.match === "domain" ? "domain" : "host");

/**
 * The exact-host key (監査 T-35): the host without a leading `www.`; IP addresses
 * and `localhost` as they are. Null where siteKey is null.
 */
export function hostKey(url: string | null | undefined): string | null {
  if (!siteKey(url)) return null;
  const s = url!.trim();
  const host = new URL(/^[a-z][a-z0-9+.-]*:/i.test(s) ? s : `https://${s}`).hostname.toLowerCase().replace(/\.$/, "");
  return host.startsWith("www.") && host.length > 4 ? host.slice(4) : host;
}

/** The key of `url` under `mode`. */
export const keyFor = (url: string | null | undefined, mode: MatchMode): string | null => (mode === "domain" ? siteKey(url) : hostKey(url));

/**
 * A page may receive a fill only over https, or plain http on this machine
 * (development). A password is never typed into a page an on-path attacker
 * can read or rewrite.
 */
export function isFillableOrigin(url: string | null | undefined): boolean {
  if (!url) return false;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol === "https:") return true;
  return u.protocol === "http:" && isLoopback(u.hostname);
}

/** True when an item with `itemUrl` may be used on a page at `pageUrl` (exact host unless `mode` is "domain"). */
export function siteMatches(itemUrl: string | null | undefined, pageUrl: string | null | undefined, mode: MatchMode = "host"): boolean {
  const a = keyFor(itemUrl, mode);
  return a !== null && a === keyFor(pageUrl, mode);
}

export interface Matchable {
  id: string;
  body: { title?: string; url?: string; username?: string; favorite?: boolean; match?: unknown } | null;
  updated_at: number;
}

/** Items for the page (each by its own match mode), most recently changed first. */
export function itemsForPage<T extends Matchable>(items: Iterable<T>, pageUrl: string | null | undefined): T[] {
  if (!siteKey(pageUrl)) return [];
  return [...items]
    .filter((it) => it.body && siteMatches(it.body.url, pageUrl, matchModeOf(it.body)))
    .sort((a, b) => b.updated_at - a.updated_at || a.id.localeCompare(b.id));
}

/**
 * #2533: items of the page's registrable domain that its exact host does not take (a login saved on
 * `member.example.com` seen on `www.example.com`). They are only shown (below the matches, with their own host),
 * never filled as they are: using one widens that item to the whole domain first (the person's choice, 監査 T-35).
 * IP addresses and `localhost` have no registrable domain: nothing is related there.
 */
export function relatedForPage<T extends Matchable>(items: Iterable<T>, pageUrl: string | null | undefined): T[] {
  const site = siteKey(pageUrl);
  if (!site || IPV4_RE.test(site) || isLoopback(site) || site.startsWith("[")) return [];
  return [...items]
    .filter((it) => it.body && siteKey(it.body.url) === site && !siteMatches(it.body.url, pageUrl, matchModeOf(it.body)))
    .sort((a, b) => b.updated_at - a.updated_at || a.id.localeCompare(b.id));
}

/** #2533: the related items the icon of a frame may list (same frame rules as inlineItems). */
export function inlineRelated<T extends Matchable>(items: Iterable<T>, frameUrl: string | null | undefined, tabUrl: string | null | undefined): T[] {
  if (!inlineFrameAllowed(frameUrl, tabUrl)) return [];
  return relatedForPage(items, tabUrl).filter((it) => siteKey(it.body!.url) === siteKey(frameUrl));
}

/** Free-text search over title, username and site (decrypted, in memory only). */
export function searchItems<T extends Matchable>(items: Iterable<T>, query: string): T[] {
  const q = query.trim().toLowerCase();
  return [...items]
    .filter((it) => {
      if (!it.body) return false;
      if (!q) return true;
      const b = it.body;
      return [b.title, b.username, b.url].some((v) => typeof v === "string" && v.toLowerCase().includes(q));
    })
    // v0.31: favorites first, then by title
    .sort(
      (a, b) =>
        Number(b.body!.favorite === true) - Number(a.body!.favorite === true) ||
        String(a.body!.title ?? "").localeCompare(String(b.body!.title ?? "")) ||
        a.id.localeCompare(b.id),
    );
}

/** What the probe reports for one frame of the tab (see content.ts → probe). */
export interface FrameReport {
  frameId: number;
  /** `location.href` of the frame, read in the extension's isolated world */
  url: string;
  /** frame is the top-level document */
  top: boolean;
  /** visible password fields */
  passwords: number;
  /** visible username-like fields */
  usernames: number;
  /** visible one-time-code fields (two-step sign-in) */
  codes?: number;
}

export type FrameChoice = { ok: true; frameId: number; url: string } | { ok: false; reason: string };

/**
 * Picks the one frame of a tab that may receive a fill for an item.
 *
 * - The tab's top-level URL (from the browser, not from the page) must be a
 *   fillable origin whose site is the item's site (exact host, or the
 *   registrable domain for an item with match "domain"). A matching iframe inside a
 *   page of another site is refused too: the outer page could be framing a
 *   real login form to collect what is typed into it.
 * - Frame 0 must report the same origin the browser gave for the tab.
 * - Candidate frames: fillable origin, same site as the item, at least one
 *   visible field. Cross-origin iframes of another site are never candidates.
 * - Prefer frames with a visible password field, then the top frame; a fill
 *   asked from the field icon of one frame (#2176) goes to that frame when it is
 *   a candidate.
 */
export function chooseFillFrame(
  itemUrl: string | null | undefined,
  tabUrl: string | null | undefined,
  frames: readonly FrameReport[],
  kind: "login" | "code" = "login",
  mode: MatchMode = "host",
  prefer?: number,
): FrameChoice {
  const site = keyFor(itemUrl, mode);
  if (!site) return { ok: false, reason: "the item has no website" };
  if (!tabUrl || !isFillableOrigin(tabUrl)) return { ok: false, reason: "this page is not served over https" };
  if (keyFor(tabUrl, mode) !== site) return { ok: false, reason: "this item belongs to a different site" };
  const top = frames.find((f) => f.frameId === 0);
  if (top && originOf(top.url) !== originOf(tabUrl)) return { ok: false, reason: "the page changed; try again" };
  const candidates = frames.filter(
    (f) =>
      isFillableOrigin(f.url) &&
      keyFor(f.url, mode) === site &&
      (kind === "code" ? (f.codes ?? 0) > 0 : f.passwords + f.usernames > 0) &&
      (f.frameId === 0) === f.top,
  );
  if (!candidates.length) return { ok: false, reason: kind === "code" ? "no visible code field on this page" : "no visible login form on this page" };
  const asked = prefer === undefined ? undefined : candidates.find((f) => f.frameId === prefer);
  if (asked) return { ok: true, frameId: asked.frameId, url: asked.url };
  candidates.sort((a, b) => Number(b.passwords > 0) - Number(a.passwords > 0) || Number(b.top) - Number(a.top) || a.frameId - b.frameId);
  const c = candidates[0]!;
  return { ok: true, frameId: c.frameId, url: c.url };
}

/** The origin a fill is bound to; the injected filler refuses any other. */
export function originOf(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/**
 * The host permission to request for the instance: scheme and host, any path.
 * Match patterns ignore the port, so `http://localhost:8787` becomes
 * `http://localhost/*`.
 */
export function hostPattern(serverUrl: string): string {
  const u = new URL(serverUrl);
  return `${u.protocol}//${u.hostname}/*`;
}

/**
 * #2176: whether a frame may show the field icon. Only frames of the tab's own
 * site (registrable domain), each over a fillable origin: never an iframe of
 * another site, never a plain-http page.
 */
export function inlineFrameAllowed(frameUrl: string | null | undefined, tabUrl: string | null | undefined): boolean {
  if (!isFillableOrigin(frameUrl) || !isFillableOrigin(tabUrl)) return false;
  const a = siteKey(frameUrl);
  return a !== null && a === siteKey(tabUrl);
}

/** The items the icon of a frame lists: those that fit the tab's page and the frame (the same items fill() will accept). */
export function inlineItems<T extends Matchable>(items: Iterable<T>, frameUrl: string | null | undefined, tabUrl: string | null | undefined): T[] {
  if (!inlineFrameAllowed(frameUrl, tabUrl)) return [];
  return itemsForPage(items, tabUrl).filter((it) => siteMatches(it.body!.url, frameUrl, matchModeOf(it.body)));
}
