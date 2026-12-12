/// <reference types="node" />
import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { BASE_PERMISSIONS, CSP, GECKO_ID, ICON_SIZES, buildManifest } from "../src/manifest.ts";
import { DEFAULT_LOCALE, STORE_TEXT, messagesOf } from "../src/store-text.ts";

describe("manifest", () => {
  for (const target of ["chrome", "firefox", "safari"] as const) {
    const m = buildManifest(target, "1.2.3");
    it(`${target}: MV3 with minimal permissions`, () => {
      expect(m.manifest_version).toBe(3);
      const perms = m.permissions as string[];
      const allowed: string[] = [...BASE_PERMISSIONS, ...(target === "chrome" ? ["offscreen"] : [])].filter((p) => target !== "safari" || p !== "idle");
      expect([...perms].sort()).toEqual([...allowed].sort());
      for (const p of ["tabs", "<all_urls>", "webRequest", "clipboardRead", "history", "cookies", "nativeMessaging"]) expect(perms).not.toContain(p);
      expect(m.host_permissions).toBeUndefined();
      expect(m.content_scripts).toBeUndefined();
      expect(m.web_accessible_resources).toBeUndefined();
    });
    it(`${target}: pages cannot reach the extension`, () => {
      expect(m.externally_connectable).toBeUndefined();
    });
    it(`${target}: strict CSP`, () => {
      const csp = (m.content_security_policy as { extension_pages: string }).extension_pages;
      expect(csp).toBe(CSP);
      const script = csp.split("; ").find((d) => d.startsWith("script-src"));
      expect(script).toBe("script-src 'self' 'wasm-unsafe-eval'");
      expect(csp).not.toContain("'unsafe-eval'");
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("require-trusted-types-for 'script'");
      // Chrome rejects IPv6 literals in CSP host sources and logs an error on every extension page.
      expect(csp).not.toMatch(/\[[0-9a-f:]+\]/i);
    });
    it(`${target}: host access only on request`, () => {
      expect(m.optional_host_permissions).toEqual(["https://*/*", "http://localhost/*", "http://127.0.0.1/*", "http://[::1]/*"]);
    });
  }
  it("chrome uses a service worker, firefox background scripts with gecko settings", () => {
    const c = buildManifest("chrome", "1.0.0");
    const f = buildManifest("firefox", "1.0.0");
    expect(c.background).toEqual({ service_worker: "background.js" });
    expect(f.background).toEqual({ scripts: ["background.js"] });
    expect(c.browser_specific_settings).toBeUndefined();
    expect((f.browser_specific_settings as { gecko: { id: string } }).gecko.id).toBe(GECKO_ID);
    expect(f.permissions as string[]).not.toContain("offscreen");
    expect((f.browser_specific_settings as { gecko: { data_collection_permissions: unknown } }).gecko.data_collection_permissions).toEqual({ required: ["authenticationInfo"] });
  });

  it("safari: background scripts, no idle or offscreen, Safari 17 for X25519", () => {
    const s = buildManifest("safari", "1.0.0");
    expect(s.background).toEqual({ scripts: ["background.js"] });
    expect(s.permissions as string[]).not.toContain("idle");
    expect(s.permissions as string[]).not.toContain("offscreen");
    expect(s.browser_specific_settings).toEqual({ safari: { strict_min_version: "17.0" } });
  });

  it("store-ready: a real add-on id, icons in every size the stores ask for, a short description", () => {
    // Firefox ties every update to the id: a placeholder must never reach the store.
    expect(GECKO_ID).not.toMatch(/example\.(com|org|net)/);
    expect(GECKO_ID).toMatch(/^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$|^[a-z0-9.-]+@[a-z0-9.-]+$/);
    for (const target of ["chrome", "firefox", "safari"] as const) {
      const m = buildManifest(target, "1.0.0");
      const icons = m.icons as Record<string, string>;
      expect(Object.keys(icons).map(Number)).toEqual([16, 32, 48, 128]);
      expect((m.action as { default_icon: Record<string, string> }).default_icon).toEqual({ 16: icons["16"], 32: icons["32"] });
      for (const [size, path] of Object.entries(icons)) {
        const file = join(fileURLToPath(new URL("..", import.meta.url)), "src", path);
        expect(existsSync(file)).toBe(true);
        const png = readFileSync(file);
        expect(png.subarray(1, 4).toString()).toBe("PNG");
        expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([Number(size), Number(size)]);
      }
      expect(m.description).toBe("__MSG_appDesc__");
      expect(m.default_locale).toBe(DEFAULT_LOCALE);
    }
    expect(ICON_SIZES).toEqual([16, 32, 48, 128]);
  });

  it("store texts: en, ja, ru, fa with every message the manifest names, short enough for the stores", () => {
    expect(Object.keys(STORE_TEXT).sort()).toEqual(["en", "fa", "ja", "ru"]);
    const used = new Set(JSON.stringify(buildManifest("chrome", "1.0.0")).match(/__MSG_(\w+)__/g)!.map((x) => x.slice(6, -2)));
    for (const lang of Object.keys(STORE_TEXT) as (keyof typeof STORE_TEXT)[]) {
      const msgs = messagesOf(lang);
      for (const key of used) expect(msgs[key]?.message, `${lang}.${key}`).toBeTruthy();
      expect(msgs.appDesc.message.length).toBeLessThanOrEqual(132);
      expect(msgs.appName.message.length).toBeLessThanOrEqual(75);
      // No links in store text (0.8.0 was rejected once for "spam and placement").
      expect(msgs.appDesc.message).not.toMatch(/https?:|www\.|\.com/);
    }
  });
});
