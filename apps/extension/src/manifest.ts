// Manifest V3 for Chrome, Firefox and Safari from one description. Pure data, imported by
// scripts/build.mjs (Node strips the types) and checked in
// test/manifest.test.ts so a permission cannot be added by accident.

import { DEFAULT_LOCALE } from "./store-text.ts";

export type Target = "chrome" | "firefox" | "safari";

/**
 * Extension pages (popup, options, offscreen, background) may run only the
 * extension's own bundled files: no remote code, no eval, no inline script.
 * `wasm-unsafe-eval` lets the bundled Argon2id WebAssembly compile; it does
 * not allow eval of JavaScript. connect-src is wide because the instance URL
 * is chosen by the user; host permissions, not the CSP, limit which origin
 * the extension can actually talk to with credentials.
 */
export const CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  // no http://[::1]:* — Chrome rejects IPv6 literals here; use localhost or 127.0.0.1 for a local instance
  "connect-src https: http://localhost:* http://127.0.0.1:*",
  "style-src 'self'",
  "img-src 'self'",
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join("; ");

/** Everything the extension may do without asking. Nothing broad. */
export const BASE_PERMISSIONS = ["activeTab", "scripting", "storage", "idle", "clipboardWrite", "alarms"] as const;

/**
 * Asked for at runtime, only for the instance origin the user typed in the
 * options page. Never granted at install time.
 */
export const OPTIONAL_HOSTS = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*", "http://[::1]/*"] as const;

/**
 * Firefox add-on id. Every update on addons.mozilla.org is tied to it, so it
 * never changes once published. A UUID needs no domain of its own.
 */
export const GECKO_ID = "{120743af-1421-42f0-8b26-e0dce75caac5}";

/** Icon sizes the stores and browsers ask for (rendered by scripts/icons.mjs). */
export const ICON_SIZES = [16, 32, 48, 128] as const;
const ICONS = Object.fromEntries(ICON_SIZES.map((s) => [s, `icons/icon-${s}.png`]));

export function buildManifest(target: Target, version: string): Record<string, unknown> {
  const m: Record<string, unknown> = {
    manifest_version: 3,
    name: "__MSG_appName__",
    short_name: "CAP SECURITY",
    version,
    default_locale: DEFAULT_LOCALE,
    description: "__MSG_appDesc__",
    icons: ICONS,
    permissions: [...BASE_PERMISSIONS],
    optional_host_permissions: [...OPTIONAL_HOSTS],
    action: { default_title: "CAP SECURITY", default_popup: "popup.html", default_icon: { 16: ICONS[16], 32: ICONS[32] } },
    options_ui: { page: "options.html", open_in_tab: true },
    commands: {
      "fill-login": {
        suggested_key: { default: "Alt+Shift+L" },
        description: "__MSG_fillLogin__",
      },
    },
    content_security_policy: { extension_pages: CSP },
  };
  if (target === "safari") {
    // Safari has no idle API (the auto-lock alarm then counts use of the extension) and no offscreen
    // documents (its background page clears the clipboard itself). X25519 in WebCrypto,
    // which the vault keys need, arrives in Safari 17.
    m.permissions = (m.permissions as string[]).filter((p) => p !== "idle");
    m.background = { scripts: ["background.js"] };
    m.browser_specific_settings = { safari: { strict_min_version: "17.0" } };
  } else if (target === "chrome") {
    // Chrome's service worker has no DOM; clearing the clipboard needs an
    // offscreen document, hence the one extra permission.
    (m.permissions as string[]).push("offscreen");
    m.background = { service_worker: "background.js" };
    m.minimum_chrome_version = "120";
    // #2906: a company's IT may set the AI guard's rules by policy (chrome.storage.managed); not a permission
    m.storage = { managed_schema: "managed-schema.json" };
  } else {
    m.background = { scripts: ["background.js"] };
    m.browser_specific_settings = {
      gecko: {
        id: GECKO_ID,
        strict_min_version: "128.0",
        // Logins leave the device only end-to-end encrypted, and only to the vault the
        // person configured; declared anyway, as Mozilla asks for credentials in any form.
        data_collection_permissions: { required: ["authenticationInfo"] },
      },
    };
  }
  return m;
}
