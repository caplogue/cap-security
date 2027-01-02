// #5218: what the iOS Simulator's UI test (UITests/VaultFlowTests.swift) talks to, on the Mac that runs it.
//
//   npm run build -w @cap/web && node apps/ios/scripts/copy-web.mjs --test 8798
//   node apps/ios/test/simhost.mjs --ready <file>      (stays up until it is killed)
//
// - the real Worker on this computer (wrangler dev, a temporary local D1), as test/webkit.mjs starts it
// - one account with two logins, made through the vault's own page in Chromium (the UI test then only signs in)
// - a page with a sign-in form on http://localhost:8799/ for Safari: the Password AutoFill extension is asked
//   for "localhost", the host of the login "Local Login"
// When all of it is there, the file given with --ready is written.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pw = require("playwright");

const PORT = 8798;
const FORM_PORT = 8799;
// the same in UITests/VaultFlowTests.swift
const EMAIL = "ios-ui@example.test";
const MASTER = "ios app walnut ferry harbor 2026";
const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..", "App", "web");
const serverDir = join(here, "..", "..", "server");
const wrangler = join(here, "..", "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const base = `http://localhost:${PORT}`;
if (readFileSync(join(web, "origin.txt"), "utf8").trim() !== base) throw new Error(`copy the web vault for the test first: node apps/ios/scripts/copy-web.mjs --test ${PORT}`);
const arg = (n) => (process.argv.indexOf(n) > 0 ? process.argv[process.argv.indexOf(n) + 1] : "");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const persist = mkdtempSync(join(tmpdir(), "cap-ios-ui-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(PORT), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${base}`,
    // the Mac that runs this has no Docker: the Worker's container (the WordPress lab) is not part of this test
    "--show-interactive-dev-session=false", "--enable-containers=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let wlog = "";
child.stdout.on("data", (d) => (wlog += d));
child.stderr.on("data", (d) => (wlog += d));
const stop = () => {
  child.kill();
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
for (const deadline = Date.now() + 120_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
  await sleep(500);
}
console.log(`server up on ${base}`);

// ---------- the account and its logins ----------
const browser = await pw.chromium.launch();
try {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, locale: "en-US", serviceWorkers: "block" });
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.accept());
  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).click({ timeout: 60_000 });
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Master password", { exact: true }).fill(MASTER);
  await page.getByLabel("Repeat master password").fill(MASTER);
  // the password alone opens this vault (the device key has its own checks in test/webkit.mjs)
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  const skip = page.getByRole("button", { name: "Skip", exact: true });
  await skip.or(page.getByRole("button", { name: "New item" })).first().waitFor({ timeout: 30_000 });
  if (await skip.isVisible()) await skip.click();
  const add = async (title, user, pass, url) => {
    await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
    await page.getByLabel("Title").fill(title);
    await page.getByLabel("Username").fill(user);
    await page.locator('input[name="item-password"]').fill(pass);
    if (url) await page.getByLabel("Website").fill(url);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByTestId("items").getByText(title).waitFor({ timeout: 60_000 });
  };
  await add("iPhone Bank", "erin", "a-long-iphone-password", "");
  await add("Local Login", "localuser", "local-secret-pass-1", `http://localhost:${FORM_PORT}/`);
  console.log(`account ${EMAIL} with 2 logins`);
} finally {
  await browser.close();
}

// ---------- the sign-in form Safari opens ----------
const form = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title>
<style>body{font:18px system-ui;margin:24px}input{display:block;font:inherit;margin:8px 0 20px;padding:10px;width:90%}</style>
<h1>Sign in</h1>
<form action="/" method="get" onsubmit="return false">
<label for="u">User name</label><input id="u" name="username" type="text" autocomplete="username" autocapitalize="none">
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form>
<p id="got" aria-live="polite"></p>
<script>
// what was filled, as text the UI test can read (a password field's value is dots to it)
setInterval(() => { const u = document.getElementById("u").value, p = document.getElementById("p").value; document.getElementById("got").textContent = u || p ? "filled " + u + " / " + p : ""; }, 300);
</script>`;
createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  res.end(form);
}).listen(FORM_PORT, "127.0.0.1", () => {
  console.log(`sign-in form on http://localhost:${FORM_PORT}/`);
  const ready = arg("--ready");
  if (ready) writeFileSync(ready, JSON.stringify({ base, form: `http://localhost:${FORM_PORT}/`, email: EMAIL }) + "\n");
});
