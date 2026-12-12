// Which CAP SECURITY app this page is shown in. apps/android and apps/ios name themselves in the user agent.
// Used by the open part (appkey.ts: the Android security-key bridge) and the cloud edition (cloud/appstore.ts).

export type AppKind = "android" | "ios" | null;

/** Which store app this page is shown in (apps/android and apps/ios name themselves in the user agent). */
export function inApp(ua = navigator.userAgent): AppKind {
  if (/CAPSecurityAndroid\//.test(ua)) return "android";
  if (/CAPSecurityiOS\//.test(ua)) return "ios";
  return null;
}
