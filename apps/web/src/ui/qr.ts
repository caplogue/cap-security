// Draws a QR code as an SVG made with DOM calls (the page's CSP allows no inline markup or styles:
// Trusted Types, style-src 'self'). The encoder is qrcode's core (pure JS, no canvas).
// @ts-expect-error -- qrcode ships no types; create() is the documented core API
import { create } from "qrcode/lib/core/qrcode.js";

const NS = "http://www.w3.org/2000/svg";

/** A square QR code for `text`, `px` wide, with a 4-module quiet zone. */
export function qrSvg(text: string, px = 200, label = "QR code"): SVGSVGElement {
  const q = create(text, { errorCorrectionLevel: "M" }) as { modules: { size: number; get(r: number, c: number): number | boolean } };
  const n = q.modules.size;
  const quiet = 4;
  const total = n + quiet * 2;
  let d = "";
  for (let r = 0; r < n; r++)
    for (let c = 0; c < n; c++) if (q.modules.get(r, c)) d += `M${c + quiet} ${r + quiet}h1v1h-1z`;
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("width", String(px));
  svg.setAttribute("height", String(px));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", label);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("class", "qr");
  const bg = document.createElementNS(NS, "rect");
  bg.setAttribute("width", String(total));
  bg.setAttribute("height", String(total));
  bg.setAttribute("fill", "#fff");
  const path = document.createElementNS(NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  return svg;
}
