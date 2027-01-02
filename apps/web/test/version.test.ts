// #3366: which build the page is, and when a /build.json counts as newer (apps/web/src/ui/buildcmp.ts, used by version.ts).
import { describe, expect, it } from "vitest";
import { entryOf, isNewer, newerFrom, versionText } from "../src/ui/buildcmp.ts";

const A = "a".repeat(64);
const B = "b".repeat(64);
const C = "c".repeat(64);

describe("isNewer", () => {
  it("is no when the manifest lists this page's files", () => {
    expect(isNewer({ js: A, css: B }, { "app.js": A, "app.css": B, "index.html": C })).toBe(false);
  });
  it("is yes when app.js or app.css differs", () => {
    expect(isNewer({ js: A, css: B }, { "app.js": C, "app.css": B })).toBe(true);
    expect(isNewer({ js: A, css: B }, { "app.js": A, "app.css": C })).toBe(true);
  });
  it("is no while this page's own hash is not known", () => {
    expect(isNewer({ js: null, css: null }, { "app.js": C, "app.css": C })).toBe(false);
    expect(isNewer({ js: A, css: null }, { "app.js": A, "app.css": C })).toBe(false);
  });
  it("is no for anything that is not a build.json", () => {
    for (const m of [null, undefined, "", "<html>", 7, [], [A], {}, { "app.js": 1 }, { "app.js": "newer" }, { "app.js": null, "app.css": {} }]) {
      expect(isNewer({ js: A, css: B }, m), JSON.stringify(m)).toBe(false);
    }
  });
});

describe("entryOf", () => {
  it("names the entry and its version from the user agent", () => {
    expect(entryOf("Mozilla/5.0 Chrome/140 Safari/537.36")).toEqual({ name: "Browser", version: "" });
    expect(entryOf("Mozilla/5.0 Electron/38 CAPSecurityDesktop/0.41.2")).toEqual({ name: "Desktop app", version: "0.41.2" });
    expect(entryOf("Mozilla/5.0 (Linux; Android 15) CAPSecurityAndroid/0.38.0")).toEqual({ name: "Android app", version: "0.38.0" });
    expect(entryOf("CAPSecurityiOS/1.2")).toEqual({ name: "iPhone app", version: "1.2" });
  });
});

// #4930: the version line with and without this page's build number
describe("versionText", () => {
  const ios = { name: "iPhone app", version: "1.0.0" };
  const web = { name: "Browser", version: "" };
  it("shows the short number when there is one", () => {
    expect(versionText(A, web)).toEqual({ hash: "aaaaaaa", full: "aaaaaaa · Browser" });
    expect(versionText(A, ios)).toEqual({ hash: "aaaaaaa", full: "aaaaaaa · iPhone app 1.0.0" });
  });
  it("leaves out the ? and the dot in an app without a number, and keeps the browser's ?", () => {
    expect(versionText(null, ios)).toEqual({ hash: null, full: "iPhone app 1.0.0" });
    expect(versionText(null, web)).toEqual({ hash: "?", full: "? · Browser" });
  });
});

// #3367: /api/health's "newer" (an app older than the newest one people can get)
describe("newerFrom", () => {
  const play = "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity";
  it("takes a well formed answer", () => {
    expect(newerFrom({ platform: "android", version: "0.38.0", latest: "0.39.3", get: play })).toEqual({ platform: "android", version: "0.38.0", latest: "0.39.3", get: play });
    expect(newerFrom({ platform: "desktop", version: "0.41.1", latest: "0.41.2", get: "" })?.get).toBe("");
  });
  it("drops an address that is not a store's or ours", () => {
    for (const get of ["javascript:alert(1)", "http://play.google.com/x", "https://play.google.com.evil.example/x", "https://evil.example/", 7, null]) {
      expect(newerFrom({ platform: "android", version: "0.38.0", latest: "0.39.3", get })?.get, String(get)).toBe("");
    }
  });
  it("is null for anything else", () => {
    for (const v of [null, undefined, "", 1, [], {}, { platform: "web", version: "1.0.0", latest: "2.0.0" }, { platform: "android", version: "<b>", latest: "2.0.0" }, { platform: "android", version: "1.0.0" }]) {
      expect(newerFrom(v), JSON.stringify(v)).toBeNull();
    }
  });
});

describe("newerToShow (#5782)", async () => {
  const { newerToShow } = await import("../src/ui/buildcmp.ts");
  const desktop = { platform: "desktop" as const, version: "0.42.1", latest: "0.42.2", get: "https://example.com/apps/" };
  const android = { platform: "android" as const, version: "0.39.0", latest: "0.39.6", get: "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity" };
  it("shows no line in the Microsoft Store package of the desktop app", () => {
    expect(newerToShow(desktop, { store: true })).toBe(null);
  });
  it("keeps the line in the installed desktop app, the phone apps and when the bridge says nothing", () => {
    expect(newerToShow(desktop, { store: false })).toEqual(desktop);
    expect(newerToShow(desktop, {})).toEqual(desktop);
    expect(newerToShow(desktop, undefined)).toEqual(desktop);
    expect(newerToShow(desktop, { store: "true" })).toEqual(desktop);
    expect(newerToShow(android, { store: true })).toEqual(android);
    expect(newerToShow(null, { store: true })).toBe(null);
  });
});
