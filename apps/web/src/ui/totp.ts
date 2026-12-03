// ---------- TOTP (two-step codes, every plan) ----------
// The secret stays in the encrypted item; codes are computed here.

import { totpCode } from "@cap/core";
import jsQR from "jsqr";
import { h } from "./dom.ts";
import { copy } from "./pwcheck.ts";

/** Reads a QR code from an image file on this device. */
export async function qrFromImage(file: Blob): Promise<string> {
  const bmp = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
  const w = Math.max(1, Math.round(bmp.width * scale));
  const hgt = Math.max(1, Math.round(bmp.height * scale));
  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = hgt;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("this browser cannot read images");
  ctx.drawImage(bmp, 0, 0, w, hgt);
  bmp.close();
  const r = jsQR(ctx.getImageData(0, 0, w, hgt).data, w, hgt, { inversionAttempts: "attemptBoth" });
  if (!r?.data) throw new Error("no QR code found in the image");
  return r.data;
}

/** A live code with the seconds left; stops by itself once it leaves the page. */
export function totpLive(getSecret: () => string): { el: HTMLElement; update: () => void } {
  const code = h("output", { class: "totp-code", "data-testid": "totp-code" });
  const left = h("span", { class: "muted", "data-testid": "totp-left" });
  const cp = h("button", { type: "button", class: "ghost" }, "Copy code");
  const el = h("div", { class: "totp", hidden: true }, code, left, cp);
  let current = "";
  cp.addEventListener("click", () => void copy(current, cp));
  const update = () => {
    const s = getSecret().trim();
    if (!s) {
      el.hidden = true;
      return;
    }
    totpCode(s)
      .then((r) => {
        current = r.code;
        code.textContent = r.code.length > 6 ? `${r.code.slice(0, 4)} ${r.code.slice(4)}` : `${r.code.slice(0, 3)} ${r.code.slice(3)}`;
        left.textContent = `${r.remaining} s`;
        el.hidden = false;
      })
      .catch(() => (el.hidden = true));
  };
  let shown = false;
  const timer = setInterval(() => {
    if (!el.isConnected && shown) return clearInterval(timer);
    shown ||= el.isConnected;
    update();
  }, 1000);
  update();
  return { el, update };
}
