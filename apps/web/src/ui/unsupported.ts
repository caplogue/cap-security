// ---------- a browser too old for the vault (v0.37) ----------
// The vault's keys need X25519 in WebCrypto (Chrome 133+, Safari 17+, Firefox 130+). An older
// browser, an Android phone whose System WebView has not been updated, or an iPhone on iOS 16 or older, cannot create or open a
// vault: say so before the first screen instead of failing at "Create account".

import { h, show } from "./dom.ts";
import { header } from "./screens.ts";

/** Whether this browser can make the vault's key pairs. */
export async function cryptoReady(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
    return true;
  } catch {
    return false;
  }
}

export function renderUnsupported() {
  const ua = navigator.userAgent;
  const android = /CAPSecurityAndroid\//.test(ua);
  const ios = /CAPSecurityiOS\//.test(ua);
  show(
    header(),
    h(
      "div",
      { class: "card", "data-testid": "unsupported" },
      h("h1", {}, "This browser is too old for the vault"),
      h(
        "p",
        {},
        android
          ? "Update Android System WebView (and Chrome) from Google Play, then open the app again."
          : ios
            ? "Update iOS in Settings > General > Software Update, then open the app again."
            : "Update your browser to the latest version, then open this page again.",
      ),
    ),
  );
}
