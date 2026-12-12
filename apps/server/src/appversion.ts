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
