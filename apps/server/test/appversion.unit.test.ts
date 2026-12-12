// MASVS-CODE-2 (#1518): phone apps older than MIN_APP are told to update.
import { describe, expect, it } from "vitest";
import { MIN_APP, appOf, compareVersions, updateRequired } from "../src/appversion.ts";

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
