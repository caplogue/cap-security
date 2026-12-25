// docs/BROWSER.md in a real browser (Playwright + Chromium) against the real Worker (wrangler dev,
// temporary D1): ASVS V3.7.5, the vault behaves as documented when a browser feature is missing.
//
//   npm run build -w @cap/web && node apps/web/test/browser-check.mjs [--shots DIR]
//
// - all features: no warning band, the sign-in screen opens
// - no Trusted Types / no CSP events: the warning band names what is missing, the vault still opens
// - no X25519 / no WebAssembly: the "too old" page lists it and no password field is shown
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const persist = mkdtempSync(join(tmpdir(), "cap-browser-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open",
    "--var", "ALIAS_DOMAIN:alias.example.com", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}


// ---------- the test ----------
const browser = await chromium.launch();
const cases = [
  { name: "all features", init: "", band: null, blocked: null },
  { name: "no Trusted Types", init: "delete window.trustedTypes;", band: "trusted-types", blocked: null },
  { name: "no CSP events", init: "delete window.SecurityPolicyViolationEvent;", band: "csp", blocked: null },
  { name: "no Trusted Types and no CSP events", init: "delete window.trustedTypes; delete window.SecurityPolicyViolationEvent;", band: "trusted-types csp", blocked: null },
  { name: "no X25519", init: "{ const g = SubtleCrypto.prototype.generateKey; SubtleCrypto.prototype.generateKey = function (a, ...r) { if (a && a.name === 'X25519') return Promise.reject(new DOMException('no', 'NotSupportedError')); return g.call(this, a, ...r); }; }", band: null, blocked: "x25519" },
  { name: "no WebAssembly", init: "delete globalThis.WebAssembly;", band: null, blocked: "wasm" },
];
try {
  for (const width of [1280, 390]) {
    for (const c of cases) {
      const ctx = await browser.newContext({ viewport: { width, height: 800 } });
      if (c.init) await ctx.addInitScript(c.init);
      const page = await ctx.newPage();
      await page.goto(base + "/");
      await page.waitForSelector(c.blocked ? "[data-testid=unsupported]" : "input[type=password], [data-testid=unsupported]", { timeout: 20000 });
      const band = await page.evaluate(() => document.querySelector("[data-testid=weak-browser]")?.getAttribute("data-weak") ?? null);
      const blocked = await page.evaluate(() => document.querySelector("[data-testid=unsupported]")?.getAttribute("data-missing") ?? null);
      const pw = await page.locator("input[type=password]").count();
      ok(band === c.band, `${width}px ${c.name}: warning band ${band ?? "none"}`);
      ok(blocked === c.blocked, `${width}px ${c.name}: blocked ${blocked ?? "no"}`);
      ok(c.blocked ? pw === 0 : pw > 0, `${width}px ${c.name}: ${c.blocked ? "no password field" : "the sign-in form opens"}`);
      if (shots) await page.screenshot({ path: join(shots, `browser-${width}-${c.name.replace(/\W+/g, "-")}.png`), fullPage: true });
      await ctx.close();
    }
  }
} finally {
  await browser.close();
  child.kill();
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
if (failures) {
  console.log(`${failures} failure(s)`);
  process.exit(1);
}
console.log("browser-check: all passed");
