// ---------- the oldest app that may still use the server (MASVS-CODE-2, #1518) ----------
// The phone apps carry the vault's code inside them (apps/android Bundle.java, apps/ios CapBundle): a fix to
// that code reaches a phone only with a new app. So the server refuses apps older than MIN_APP, and the vault
// code in a newer app shows an "update the app" page instead of opening (apps/web/src/ui/update.ts).
// The apps say what they are in their User-Agent: "CAPSecurityAndroid/0.38.0", "CAPSecurityiOS/0.40.0".
// Raise a number here when a release fixes something the older apps must not keep (only after the new
// version is live in the store, or nobody can open their vault). /api/health always answers, so the page
// learns why; every other /api/ call from an older app gets 426.

export type AppPlatform = "android" | "ios";

/** The oldest app version the server serves. Android 0.38.0 is the first Google Play build; iOS has no store build yet. */
export const MIN_APP: Record<AppPlatform, string> = { android: "0.38.0", ios: "0.40.0" };

/** Where the update is. The App Store page does not exist yet: the page then says "the App Store" without a link. */
export const STORE_URL: Record<AppPlatform, string> = {
  android: "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity",
  ios: "",
};

const UA_RE = /\bCAPSecurity(Android|iOS)\/(\d{1,6}(?:\.\d{1,6}){0,2})\b/;

/** The app and its version from a User-Agent; null for a browser, the desktop app, the extension or the CLI. */
export function appOf(ua: string): { platform: AppPlatform; version: string } | null {
  const m = UA_RE.exec(ua);
  if (!m) return null;
  return { platform: m[1] === "Android" ? "android" : "ios", version: m[2]! };
}

/** Compares "1.2.3" style versions (missing parts are 0). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

export interface UpdateRequired {
  platform: AppPlatform;
  version: string;
  min: string;
  store: string;
}

/** What to tell an app older than MIN_APP; null when the caller is not one. */
export function updateRequired(ua: string, min: Record<AppPlatform, string> = MIN_APP): UpdateRequired | null {
  const app = appOf(ua);
  if (!app || compareVersions(app.version, min[app.platform]) >= 0) return null;
  return { platform: app.platform, version: app.version, min: min[app.platform], store: STORE_URL[app.platform] };
}

// ---------- the newest version people can get (#3367) ----------
// Apart from the gate above (which refuses), this only tells: an app or extension older than what its
// store serves now shows one line with a way to update. Nothing is refused because of it.
// A number here is what the store / download page serves to people NOW ("" = nothing is published there):
// raise it only after the new version is live, like MIN_APP. A number that lags behind only means no line.
//   android: Google Play production 0.39.6 (public listing, checked 2026-12-31 #4078). desktop: example.com/apps (Windows) 0.42.2 (2027-01-01 #5768).
//   extension: Chrome Web Store 0.10.3 (fetchStatus published); Firefox 0.11.0 (AMO current_version, 2026-12-23); Edge and Safari have none published.
export type ExtensionStore = "chrome" | "firefox" | "edge" | "safari";
export interface LatestApp {
  android: string;
  ios: string;
  desktop: string;
  extension: Record<ExtensionStore, string>;
}
export const LATEST_APP: LatestApp = {
  android: "0.39.6", // #4078 2026-12-31: the public Play listing (ja/JP) shows 0.39.6
  ios: "",
  desktop: "0.42.2", // 2027-01-01: https://example.com/apps/windows/setup.exe serves 0.42.2 (size and SHA-256 match the signed build)
  extension: { chrome: "0.10.3", firefox: "0.11.0", edge: "", safari: "" }, // #3410: CWS fetchStatus published 0.10.3; AMO current_version 0.11.0
};

/** Where a newer app is: fixed addresses of ours or of the store ("" = no page yet: the line then has no button). */
// desktop (#5694, EU CRA Annex I (2)(c)): the download page of the Windows installer, which also links the Linux build
export const GET_APP: Record<"android" | "ios" | "desktop", string> = { android: STORE_URL.android, ios: STORE_URL.ios, desktop: "https://example.com/apps/" };

const ENTRY_RE = /\bCAPSecurity(Android|iOS|Desktop)\/(\d{1,6}(?:\.\d{1,6}){0,2})\b/;

export interface NewerApp {
  platform: "android" | "ios" | "desktop";
  version: string;
  latest: string;
  get: string;
}

/** What to tell an app (by its User-Agent) that is older than the newest one people can get; null otherwise. */
export function newerApp(ua: string, latest: LatestApp = LATEST_APP, get: Record<NewerApp["platform"], string> = GET_APP): NewerApp | null {
  const m = ENTRY_RE.exec(ua);
  if (!m) return null;
  const platform = m[1] === "Android" ? "android" : m[1] === "iOS" ? "ios" : "desktop";
  const newest = latest[platform];
  if (!/^\d{1,6}(\.\d{1,6}){0,2}$/.test(newest) || compareVersions(m[2]!, newest) >= 0) return null;
  return { platform, version: m[2]!, latest: newest, get: get[platform] };
}
