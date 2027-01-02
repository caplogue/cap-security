// MASVS-CODE-2 (#1518): phone apps older than MIN_APP are told to update.
import { describe, expect, it } from "vitest";
import { GET_APP, LATEST_APP, type LatestApp, MIN_APP, appOf, compareVersions, newerApp, updateRequired } from "../src/appversion.ts";

const android = (v: string) => `Mozilla/5.0 (Linux; Android 14; wv) AppleWebKit/537.36 Chrome/131 Mobile Safari/537.36 CAPSecurityAndroid/${v}`;
const ios = (v: string, extra = "") => `Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CAPSecurityiOS/${v}${extra}`;

describe("appOf", () => {
  it("reads the app and its version from the User-Agent", () => {
    expect(appOf(android("0.38.0"))).toEqual({ platform: "android", version: "0.38.0" });
    expect(appOf(ios("0.40.0", " CAPSecurityAutoFill"))).toEqual({ platform: "ios", version: "0.40.0" });
  });
  it("is null for browsers and the other clients", () => {
    expect(appOf("Mozilla/5.0 (Windows NT 10.0) Chrome/131")).toBeNull();
    expect(appOf("Mozilla/5.0 Electron CAPSecurityDesktop/1.0.0")).toBeNull();
    expect(appOf("")).toBeNull();
  });
});

describe("compareVersions", () => {
  it("compares part by part, missing parts are 0", () => {
    expect(compareVersions("0.38.0", "0.38.0")).toBe(0);
    expect(compareVersions("0.37.9", "0.38.0")).toBe(-1);
    expect(compareVersions("0.100.0", "0.38.0")).toBe(1);
    expect(compareVersions("1", "0.99.99")).toBe(1);
    expect(compareVersions("1.0", "1.0.0")).toBe(0);
  });
});

describe("updateRequired", () => {
  it("lets the minimum and newer apps through", () => {
    expect(updateRequired(android(MIN_APP.android))).toBeNull();
    expect(updateRequired(android("9.0.0"))).toBeNull();
    expect(updateRequired(ios(MIN_APP.ios))).toBeNull();
  });
  it("tells an older app what to update to and where", () => {
    expect(updateRequired(android("0.37.0"), { android: "0.38.0", ios: "0.40.0" })).toEqual({
      platform: "android",
      version: "0.37.0",
      min: "0.38.0",
      store: "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity",
    });
    expect(updateRequired(ios("0.39.9"), { android: "0.38.0", ios: "0.40.0" })?.min).toBe("0.40.0");
  });
  it("never stops a browser", () => {
    expect(updateRequired("Mozilla/5.0 Chrome/40", { android: "99.0.0", ios: "99.0.0" })).toBeNull();
  });
});

// #3367: the line for an app older than the newest one people can get (tells only; the gate above is apart)
describe("newerApp", () => {
  const latest: LatestApp = { android: "0.39.3", ios: "", desktop: "0.41.2", extension: { chrome: "0.11.0", firefox: "", edge: "", safari: "" } };
  const get = { android: "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity", ios: "", desktop: "" };
  it("an older app gets its platform, both versions and where to get it", () => {
    expect(newerApp("Mozilla/5.0 (Linux; Android 14; wv) CAPSecurityAndroid/0.38.0", latest, get)).toEqual({ platform: "android", version: "0.38.0", latest: "0.39.3", get: get.android });
    expect(newerApp("Mozilla/5.0 Electron/38 CAPSecurityDesktop/0.41.0", latest, get)).toEqual({ platform: "desktop", version: "0.41.0", latest: "0.41.2", get: "" });
  });
  it("the same or a newer app, a platform with nothing published, a browser: null", () => {
    expect(newerApp("x CAPSecurityAndroid/0.39.3", latest, get)).toBeNull();
    expect(newerApp("x CAPSecurityAndroid/0.40.0", latest, get)).toBeNull();
    expect(newerApp("x CAPSecurityiOS/0.1.0", latest, get)).toBeNull();
    expect(newerApp("Mozilla/5.0 Chrome/140 Safari/537.36", latest, get)).toBeNull();
    expect(newerApp("", latest, get)).toBeNull();
  });
  // #5694 (EU CRA Annex I (2)(c)): the desktop app's line has a way to the download page
  it("the desktop app downloaded from our site is sent to the download page", () => {
    expect(GET_APP.desktop).toBe("https://example.com/apps/");
    expect(newerApp("Mozilla/5.0 Electron/38 CAPSecurityDesktop/0.0.1", { ...latest, desktop: "0.41.2" })?.get).toBe("https://example.com/apps/");
  });
  it("the table names only versions (or nothing) and never asks for more than the gate allows", () => {
    for (const v of [LATEST_APP.android, LATEST_APP.ios, LATEST_APP.desktop, ...Object.values(LATEST_APP.extension)]) expect(v).toMatch(/^(\d+\.\d+\.\d+)?$/);
    // what people can get is never older than what the server still serves
    if (LATEST_APP.android) expect(compareVersions(LATEST_APP.android, MIN_APP.android)).toBeGreaterThanOrEqual(0);
  });
});
