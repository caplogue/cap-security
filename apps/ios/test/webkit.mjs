// The iOS app's page, checked in WebKit (Safari's engine) on any computer (v0.40).
// The app shows App/web/vault.html with loadSimulatedRequest under the server's origin and the
// headers of csp.txt; here Playwright answers the page's navigation the same way, and everything
// else (the API) goes to the real Worker on this computer (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/ios/scripts/copy-web.mjs --test 8798
//   node apps/ios/test/webkit.mjs [--shots DIR] [--browser chromium]
//
// Checks: the page starts under its strict policy (no inline code but its own, nothing blocked);
// the vault's code is never asked of the server; register, add an item, lock and unlock.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pw = require("playwright");

const PORT = 8798;
const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..", "App", "web");
const serverDir = join(here, "..", "..", "server");
const wrangler = join(here, "..", "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const base = `http://localhost:${PORT}`;
if (readFileSync(join(web, "origin.txt"), "utf8").trim() !== base) throw new Error(`copy the web vault for the test first: node apps/ios/scripts/copy-web.mjs --test ${PORT}`);
const arg = (n) => (process.argv.indexOf(n) > 0 ? process.argv[process.argv.indexOf(n) + 1] : "");
const shots = arg("--shots");
if (shots) mkdirSync(shots, { recursive: true });
const engine = arg("--browser") || "webkit";
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

// the headers the app sends with its page (VaultViewController.swift)
const headers = (csp) => ({
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": csp,
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cache-control": "no-store, no-transform",
});
const vaultHtml = readFileSync(join(web, "vault.html"));
const cspVault = readFileSync(join(web, "csp.txt"), "utf8").trim();

// ---------- the server on this computer ----------
const persist = mkdtempSync(join(tmpdir(), "cap-ios-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe" });
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(PORT), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "ONION_ORIGIN"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${base}`,
    "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let wlog = "";
child.stdout.on("data", (d) => (wlog += d));
child.stderr.on("data", (d) => (wlog += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
  await sleep(500);
}

const browser = await pw[engine].launch();
try {
  const ctx = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
    isMobile: engine !== "firefox",
    hasTouch: true,
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/0.40.0",
    locale: "en-US",
    serviceWorkers: "block",
  });
  const asked = [];
  // a navigation inside the vault's origin gets the app's own page, as loadSimulatedRequest does
  await ctx.route(`${base}/**`, async (route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (/^\/(app\.js|app\.css|index\.html|sw\.js)$/.test(p)) asked.push(p);
    if (req.isNavigationRequest() && !p.startsWith("/api")) return route.fulfill({ status: 200, headers: headers(cspVault), body: vaultHtml });
    return route.continue();
  });
  // every violation is reported by the page itself, with where it came from: Playwright's WebKit puts
  // its own inline stylesheet into the page (from web-inspector://), which the policy refuses; that
  // one is the test tool's, not the app's, so it is not counted
  await ctx.addInitScript(() =>
    document.addEventListener("securitypolicyviolation", (e) => {
      if (!/web-inspector:\/\//.test(String(new Error().stack))) console.log("CSP-VIOLATION " + JSON.stringify({ directive: e.violatedDirective, file: e.sourceFile, line: e.lineNumber, sample: e.sample, blocked: e.blockedURI }));
    }),
  );
  const page = await ctx.newPage();
  const problems = [];
  let step = "start";
  // Playwright's WebKit adds its own stylesheet to the page while it takes a screenshot, which the
  // page's policy refuses: not the app's doing, so messages while it does are not counted
  let snapping = false;
  const snap = async (name) => {
    if (!shots) return;
    snapping = true;
    await page.screenshot({ path: join(shots, name) });
    await sleep(300);
    snapping = false;
  };
  page.on("pageerror", (e) => problems.push(String(e)));
  page.on("console", (m) => {
    const t = m.text();
    if (t.startsWith("CSP-VIOLATION ")) return problems.push(`[${step}] ${t}`);
    // the browser's own line for a refused stylesheet comes with the event above, which says whose it was
    if (/^Refused to apply a stylesheet/.test(t)) return;
    if (!snapping && /Content Security Policy|Refused to/i.test(t)) problems.push(`[${step}] ${t}`);
  });
  page.on("dialog", (d) => d.accept());
  await page.goto(base + "/");
  try {
    await page.getByRole("button", { name: "Create an account" }).or(page.getByTestId("unsupported")).waitFor({ timeout: 60_000 });
  } catch (e) {
    console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 600), "| problems:", problems);
    throw e;
  }
  if (await page.getByTestId("unsupported").isVisible()) {
    ok(/Software Update/.test(await page.getByTestId("unsupported").innerText()), "an old iOS: the app asks to update iOS");
    throw new Error(`this ${engine} has no X25519 in WebCrypto: the vault cannot run in it`);
  }
  ok(true, `the app's page starts in ${engine} under its own strict policy`);
  ok(await page.evaluate(() => isSecureContext), "the vault runs in a secure context");
  ok(/CAPSecurityiOS\//.test(await page.evaluate(() => navigator.userAgent)), "the page knows it is in the iOS app");
  await snap(`ios-${engine}-start.png`);

  // ---------- register, add an item ----------
  step = "register";
  const email = `ios-${Date.now()}@example.test`;
  const master = "ios app master password 2026";
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  step = "item";
  await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
  await page.getByLabel("Title").fill("iPhone Bank");
  await page.getByLabel("Username").fill("erin");
  await page.locator('input[name="item-password"]').fill("a-long-iphone-password");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 60_000 });
  ok(true, "register and save an item through the server");
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "the page fits the phone's width");
  await snap(`ios-${engine}-list.png`);
  step = "lang";
  await page.locator("footer.lang select").selectOption("ja");
  await page.getByText("すべてのフォルダ").first().waitFor({ state: "attached" });
  await sleep(300);
  await snap(`ios-${engine}-list-ja.png`);
  await page.locator("footer.lang select").selectOption("en");

  // ---------- the app locks by reloading its page (going to the background) ----------
  step = "lock";
  await page.reload();
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("iPhone Bank").count()), "a reload locks the vault: the items are gone from the screen");
  const emailBox = page.getByLabel("Email");
  if (await emailBox.isVisible()) await emailBox.fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 120_000 });
  ok(true, "sign in again after the lock: the item comes back");

  ok(!asked.length, `the server is never asked for the vault's code${asked.length ? ": " + asked.join(" ") : ""}`);
  ok(!problems.length, `no errors and nothing blocked by the policy${problems.length ? ": " + problems.join(" | ") : ""}`);
} finally {
  await browser.close();
  child.kill();
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
