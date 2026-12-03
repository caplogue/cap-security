// Renders src/icons/icon-<size>.png from the CAPLOGUE panda (store/icon-source-panda.webp, 640x960).
// The head is cropped to a square on a black rounded tile (2026-12-02: the vault shield was replaced by the panda).
//   node scripts/icons.mjs        (needs Playwright's Chromium)
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const src = "data:image/webp;base64," + readFileSync(join(here, "..", "store", "icon-source-panda.webp")).toString("base64");
// Square around the head in the 640x960 source (left, top, side): the whole head for the large sizes,
// tighter on the face (censor bar, nose, grin) for the toolbar sizes so the bar still reads at 16px.
const cropFor = (size) => (size >= 48 ? { x: 0, y: 30, side: 640 } : { x: 90, y: 150, side: 460 });
const browser = await chromium.launch();
try {
  for (const size of [16, 32, 48, 128]) {
    const page = await browser.newPage({ viewport: { width: size, height: size }, deviceScaleFactor: 1 });
    const CROP = cropFor(size);
    const k = size / CROP.side;
    const radius = Math.round(size * 0.18);
    await page.setContent(`<html><body style="margin:0;background:transparent">
<div id="i" style="width:${size}px;height:${size}px;border-radius:${radius}px;overflow:hidden;background:#000;position:relative">
<img src="${src}" style="position:absolute;left:${-CROP.x * k}px;top:${-CROP.y * k}px;width:${640 * k}px;height:${960 * k}px"></div></body></html>`);
    await page.waitForFunction(() => document.querySelector("img").complete);
    await page.locator("#i").screenshot({ path: join(here, "..", "src", "icons", `icon-${size}.png`), omitBackground: true });
    await page.close();
  }
} finally {
  await browser.close();
}
console.log("icons written");
