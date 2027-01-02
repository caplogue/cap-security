// #3366: the parts of ui/version.ts with no DOM, so the test can load them.

export interface OwnBuild {
  /** sha256 (hex) of the app.js and app.css this page runs; null while not known */
  js: string | null;
  css: string | null;
}

/** Whether a /build.json lists another app.js or app.css than this page runs. Anything malformed or unknown is "no". */
export function isNewer(mine: OwnBuild, manifest: unknown): boolean {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return false;
  const m = manifest as Record<string, unknown>;
  const differs = (own: string | null, theirs: unknown) => !!own && typeof theirs === "string" && /^[0-9a-f]{64}$/.test(theirs) && theirs !== own;
  return differs(mine.js, m["app.js"]) || differs(mine.css, m["app.css"]);
}

/** The entry this page runs in: the apps add CAPSecurity<Kind>/<version> to their user agent. */
export function entryOf(ua: string): { name: string; version: string } {
  const m = /CAPSecurity(Desktop|Android|iOS|Mac)\/([0-9][0-9A-Za-z.+-]*)/.exec(ua);
  if (!m) return { name: "Browser", version: "" };
  return { name: ENTRY_NAMES[m[1]!] ?? "Browser", version: m[2]! };
}
const ENTRY_NAMES: Record<string, string> = { Desktop: "Desktop app", Android: "Android app", iOS: "iPhone app", Mac: "Mac app" };

/**
 * #4930: what the version line shows. `hash` is the short build number, or null when the line shows none:
 * an app whose page carries its code inside the HTML (no /app.js tag, the iPhone app) has no number to show,
 * so it says only the app's name and version instead of "? · iPhone app 1.0.0". The browser keeps "?".
 */
export function versionText(js: string | null, entry: { name: string; version: string }): { hash: string | null; full: string } {
  const what = `${entry.name}${entry.version ? ` ${entry.version}` : ""}`;
  if (js) return { hash: js.slice(0, 7), full: `${js.slice(0, 7)} · ${what}` };
  if (entry.name === "Browser") return { hash: "?", full: `? · ${what}` };
  return { hash: null, full: what };
}

/** #3367: /api/health's "newer": this app is older than the newest one people can get (apps/server/src/appversion.ts). */
export interface NewerApp {
  platform: "android" | "ios" | "desktop";
  version: string;
  latest: string;
  /** where to get it: a store page or our own download page; "" when there is none (then no button) */
  get: string;
}
const VERSION_RE = /^\d{1,6}(\.\d{1,6}){0,2}$/;
const GET_RE = /^https:\/\/(play\.google\.com|apps\.apple\.com|apps\.microsoft\.com|example\.com)\//;

/** The "newer" part of /api/health when it is well formed; anything else is null. An address not of a store or ours is dropped. */
export function newerFrom(v: unknown): NewerApp | null {
  const n = v as Partial<NewerApp> | null | undefined;
  if (!n || typeof n !== "object") return null;
  if (n.platform !== "android" && n.platform !== "ios" && n.platform !== "desktop") return null;
  if (typeof n.version !== "string" || typeof n.latest !== "string" || !VERSION_RE.test(n.version) || !VERSION_RE.test(n.latest)) return null;
  return { platform: n.platform, version: n.version, latest: n.latest, get: typeof n.get === "string" && GET_RE.test(n.get) ? n.get : "" };
}

/**
 * #5782: whether the "newer version" line is shown. Not in the Microsoft Store package of the desktop app
 * (capDesktop.store): the number the server names is the installer's on the operator's download page, the Store has its own
 * versions and brings them by itself, and the line's button led out of the Store to that installer.
 */
export function newerToShow(n: NewerApp | null, desktop: { store?: unknown } | null | undefined): NewerApp | null {
  if (!n) return null;
  return n.platform === "desktop" && desktop?.store === true ? null : n;
}
