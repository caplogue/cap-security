// /.well-known/apple-app-site-association (src/routes/web.ts). Only when APPLE_APP_IDS is set.
import { describe, expect, inject, it } from "vitest";
import { appleAppSiteAssociation } from "../src/routes/web.ts";

describe("apple-app-site-association", () => {
  it("names the operator's apps for passkeys, once each", () => {
    const t = appleAppSiteAssociation({ APPLE_APP_IDS: " ABCDE12345.com.example.capsecurity, ABCDE12345.com.example.capsecurity ,ZYXWV98765.org.example.vault" });
    expect(JSON.parse(t!)).toEqual({ webcredentials: { apps: ["ABCDE12345.com.example.capsecurity", "ZYXWV98765.org.example.vault"] } });
  });

  it("unset, empty, or a malformed ID means no file", () => {
    expect(appleAppSiteAssociation({})).toBeNull();
    expect(appleAppSiteAssociation({ APPLE_APP_IDS: " , " })).toBeNull();
    expect(appleAppSiteAssociation({ APPLE_APP_IDS: "com.example.app" })).toBeNull();
    expect(appleAppSiteAssociation({ APPLE_APP_IDS: "ABCDE12345.com.example.app,abcde.x.y" })).toBeNull();
    expect(appleAppSiteAssociation({ APPLE_APP_IDS: 'ABCDE12345.com.example.app"}' })).toBeNull();
  });

  it("the test server has none configured: 404", async () => {
    const r = await fetch(`${inject("baseUrl")}/.well-known/apple-app-site-association`);
    expect(r.status).toBe(404);
  });
});
