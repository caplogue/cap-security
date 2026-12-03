// Store screenshots (1280×800) of the real built extension in Chromium:
// the popup and the options page, each framed on a plain backdrop. The popup
// opened as a page is refused by the background (it accepts only the real
// popup), so for the picture only its channel answers with demo data: what is
// drawn is the real popup.html / popup.js.
//   node scripts/build.mjs && node scripts/store-shots.mjs
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..", "dist", "chrome");
const out = join(here, "..", "store", "screenshots");
const profile = mkdtempSync(join(tmpdir(), "cap-ext-"));
const ctx = await chromium.launchPersistentContext(profile, {
  headless: true,
  channel: "chromium",
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  viewport: { width: 1280, height: 800 },
});
try {
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15_000 });
  const id = new URL(sw.url()).host;
  const frame = async (page, path, name, caption, w, hgt) => {
    const shot = await page.screenshot({ type: "png" });
    const stage = await ctx.newPage();
    await stage.setContent(`<html><body style="margin:0;width:1280px;height:800px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:28px;background:#0f172a;font:600 28px system-ui,sans-serif;color:#e2e8f0">
      <div>${caption}</div>
      <img src="data:image/png;base64,${shot.toString("base64")}" style="width:${w}px;height:${hgt}px;border-radius:12px;box-shadow:0 20px 60px rgba(0,0,0,.5);background:#fff">
    </body></html>`);
    await stage.screenshot({ path: join(out, name) });
    await stage.close();
  };
  const demo = {
    state: { configured: true, server: "https://vault.example.com", email: "you@example.com", unlocked: true },
    page: {
      url: "https://github.com", site: "github.com", fillable: true,
      items: [
        { id: "v/1", title: "GitHub", username: "octocat", site: "github.com", matches: true, hasAlias: true, hasTotp: true },
        { id: "v/2", title: "GitHub (work)", username: "octo-work", site: "github.com", matches: true, hasAlias: false, hasTotp: false },
      ],
    },
  };
  await ctx.addInitScript((answers) => {
    if (!location.pathname.endsWith("/popup.html")) return;
    const listeners = [];
    chrome.runtime.connect = () => ({
      onMessage: { addListener: (cb) => listeners.push(cb) },
      onDisconnect: { addListener: () => {} },
      postMessage: ({ seq, req }) => setTimeout(() => listeners.forEach((cb) => cb({ seq, ok: true, result: answers[req.op] ?? null })), 10),
      disconnect: () => {},
    });
  }, demo);
  const popup = await ctx.newPage();
  await popup.setViewportSize({ width: 360, height: 520 });
  await popup.goto(`chrome-extension://${id}/popup.html`);
  await popup.waitForTimeout(800);
  await frame(popup, "popup.html", "1-popup.png", "Logins for this site only — never for a look-alike", 360, 520);
  const opts = await ctx.newPage();
  await opts.setViewportSize({ width: 900, height: 560 });
  await opts.goto(`chrome-extension://${id}/options.html`);
  await opts.waitForTimeout(800);
  await frame(opts, "options.html", "2-options.png", "Your own vault: self-hosted or hosted", 900, 560);
} finally {
  await ctx.close();
  rmSync(profile, { recursive: true, force: true });
}
console.log("screenshots in store/screenshots");
