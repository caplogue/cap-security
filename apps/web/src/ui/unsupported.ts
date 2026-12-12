// ---------- what the browser must have, and what happens when it does not (v0.37, ASVS V3.1.1・V3.7.5) ----------
// docs/BROWSER.md is the policy this file carries out:
// - Required (the vault does not open; a page says what to update):
//   a secure context (HTTPS, so HSTS and the Secure cookies apply), WebCrypto with X25519
//   (Chrome 133+, Safari 17+, Firefox 130+) and WebAssembly (Argon2id of the master password).
//   An older browser, an Android phone whose System WebView has not been updated, or an iPhone on
//   iOS 16 or older, cannot create or open a vault: say so before the first screen instead of failing at "Create account".
// - Expected (the vault opens, with a warning band that stays on every screen):
//   Trusted Types and Content Security Policy (with violation events). The server sends both
//   headers; a browser that does not enforce them loses that second line of defence against
//   script injection, so the user is told to update.

import { h, show } from "./dom.ts";
import { header } from "./screens.ts";
import { translateTree } from "../i18n/index.ts";

export type Need = "https" | "x25519" | "wasm";
export type Want = "trusted-types" | "csp";
export interface BrowserCheck {
  /** Required features that are missing: the vault must not open. */
  missing: Need[];
  /** Expected features that are missing: open with a warning. */
  weak: Want[];
}

/** Whether this browser can make the vault's key pairs. */
export const cryptoReady = (): Promise<boolean> => x25519In(globalThis);

/** Checks the browser against docs/BROWSER.md. */
export async function browserCheck(g: typeof globalThis = globalThis): Promise<BrowserCheck> {
  const missing: Need[] = [];
  const weak: Want[] = [];
  if (g.isSecureContext !== true) missing.push("https");
  if (!(await x25519In(g))) missing.push("x25519");
  if (typeof (g as { WebAssembly?: { instantiate?: unknown } }).WebAssembly?.instantiate !== "function") missing.push("wasm");
  const tt = (g as { trustedTypes?: { createPolicy?: unknown } }).trustedTypes;
  if (typeof tt?.createPolicy !== "function") weak.push("trusted-types");
  if (typeof (g as { SecurityPolicyViolationEvent?: unknown }).SecurityPolicyViolationEvent !== "function") weak.push("csp");
  return { missing, weak };
}
async function x25519In(g: typeof globalThis): Promise<boolean> {
  try {
    await g.crypto!.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    return true;
  } catch {
    return false;
  }
}

const NEED_TEXT: Record<Need, string> = {
  https: "The page is not on a secure (HTTPS) connection.",
  x25519: "The browser cannot make the vault's encryption keys (X25519 in WebCrypto).",
  wasm: "The browser cannot run WebAssembly, needed to protect the master password.",
};

export function renderUnsupported(missing: Need[] = ["x25519"]) {
  const ua = navigator.userAgent;
  const android = /CAPSecurityAndroid\//.test(ua);
  const ios = /CAPSecurityiOS\//.test(ua);
  const onlyHttps = missing.length === 1 && missing[0] === "https";
  show(
    header(),
    h(
      "div",
      { class: "card", "data-testid": "unsupported", "data-missing": missing.join(" ") },
      h("h1", {}, onlyHttps ? "Open the vault over HTTPS" : "This browser is too old for the vault"),
      h("ul", {}, ...missing.map((m) => h("li", {}, NEED_TEXT[m]))),
      h(
        "p",
        {},
        onlyHttps
          ? "Use the https:// address of this vault. The vault does not open on an insecure connection."
          : android
            ? "Update Android System WebView (and Chrome) from Google Play, then open the app again."
            : ios
              ? "Update iOS in Settings > General > Software Update, then open the app again."
              : "Update your browser to the latest version, then open this page again.",
      ),
    ),
  );
}

/** The warning band for a browser without Trusted Types or CSP: outside #app, so it stays on every screen. */
export function warnWeak(weak: Want[]) {
  if (!weak.length || document.querySelector("[data-testid=weak-browser]")) return;
  const band = h(
    "div",
    { class: "card", role: "alert", "data-testid": "weak-browser", "data-weak": weak.join(" ") },
    h("strong", {}, "This browser lacks some protections against malicious scripts"),
    " ",
    h(
      "span",
      {},
      weak.includes("trusted-types") && weak.includes("csp")
        ? "It does not enforce Trusted Types or the Content Security Policy."
        : weak.includes("trusted-types")
          ? "It does not enforce Trusted Types."
          : "It does not enforce the Content Security Policy.",
    ),
    " ",
    h("span", {}, "Your vault still opens, but update the browser to the latest version as soon as you can."),
  );
  translateTree(band);
  const app = document.getElementById("app");
  if (app?.parentNode) app.parentNode.insertBefore(band, app);
  else document.body.prepend(band);
}
