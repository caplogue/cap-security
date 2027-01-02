// #3376: the lock reload when the server has ANOTHER build of the web vault than the app.
// The hosted server is deployed far more often than the app is installed, so its index.html names
// an app.js integrity the app's own app.js does not match. If the reload of /items after a lock takes
// the page from the server, the app's app.js is refused and the window stays on "Loading…" (#3348).
//
//   npm run build -w @cap/web && npm run e2e:lock -w @cap/desktop
//
// The real Electron app against the real Worker (wrangler dev, temporary local D1). apps/web/dist/index.html
// (what the server serves) gets another integrity for app.js; the app keeps its own copy (web/). It is put
// back at the end.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const electronPath = require("electron");

const here = dirname(fileURLToPath(import.meta.url));
const appDir = join(here, "..");
const serverDir = join(appDir, "..", "server");
const serverIndex = join(appDir, "..", "web", "dist", "index.html");
const wrangler = join(appDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
/** From "lock" to the sign-in screen (#3376). */
const LIMIT_MS = 2000;

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

const original = readFileSync(serverIndex, "utf8");
const otherSri = "sha384-" + createHash("sha384").update("another build of app.js").digest("base64");
const changed = original.replace(/(src="\/app\.js(?:\?v=[0-9a-f]+)?" integrity=")[^"]+/, `$1${otherSri}`);
if (changed === original) throw new Error("no app.js integrity in apps/web/dist/index.html (run: npm run build -w @cap/web)");

let server, app, browser;
try {
  writeFileSync(serverIndex, changed);

  const persist = mkdtempSync(join(tmpdir(), "cap-desk-lock-"));
  execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
  const port = 26000 + Math.floor(Math.random() * 2000);
  server = spawn(
    process.execPath,
    [wrangler, "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
      ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`,
      "--show-interactive-dev-session=false", "--enable-containers=false"],
    { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let wlog = "";
  server.stdout.on("data", (d) => (wlog += d));
  server.stderr.on("data", (d) => (wlog += d));
  const base = `http://localhost:${port}`;
  for (const deadline = Date.now() + 90_000; ; ) {
    try {
      if ((await fetch(`${base}/api/health`)).ok) break;
    } catch {}
    if (Date.now() > deadline || server.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
    await pause(500);
  }
  const served = await (await fetch(`${base}/items`, { headers: { "sec-fetch-mode": "navigate", accept: "text/html" } })).text();
  ok(served.includes(otherSri) && !readFileSync(join(appDir, "web", "index.html"), "utf8").includes(otherSri), "the server's page at /items names another app.js than the one inside the app");

  const ctl = join(persist, "ctl.txt");
  writeFileSync(ctl, "");
  const appEnv = { ...process.env, CAP_VAULT_ORIGIN: base, CAP_DESKTOP_LOG: "1", CAP_DESKTOP_TEST: "1", CAP_DESKTOP_CTL: ctl };
  delete appEnv.ELECTRON_RUN_AS_NODE;
  const cdpPort = 28100 + Math.floor(Math.random() * 1000);
  let out = "";
  app = spawn(electronPath, [appDir, `--user-data-dir=${join(persist, "ud")}`, `--remote-debugging-port=${cdpPort}`, "--lang=en-US"], { env: appEnv, stdio: ["ignore", "pipe", "pipe"] });
  app.stdout.on("data", (d) => (out += d));
  app.stderr.on("data", (d) => (out += d));
  const send = (line) => appendFileSync(ctl, line + "\n");
  const passkeyLog = () => {
    try {
      return readFileSync(join(persist, "ud", "passkey.log"), "utf8");
    } catch {
      return "";
    }
  };

  for (const deadline = Date.now() + 60_000; ; ) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
      break;
    } catch {
      if (Date.now() > deadline || app.exitCode !== null) throw new Error(`the app did not open its window:\n${out}`);
      await pause(500);
    }
  }
  const ctx = browser.contexts()[0];
  let page;
  for (let i = 0; !page && i < 100; i++) {
    page = ctx.pages().find((p) => p.url().startsWith(base));
    if (!page) await pause(200);
  }
  if (!page) throw new Error(`no vault page\n${out}`);

  const email = `lock-${Date.now()}@example.test`;
  const master = "desktop app walnut ferry harbor 2026";
  const masterBox = page.getByLabel("Master password", { exact: true });
  const item = page.getByTestId("items").getByText("Lock Bank");
  await page.getByRole("button", { name: "Create an account" }).click({ timeout: 30_000 });
  await page.getByLabel("Email").fill(email);
  await masterBox.fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  // the welcome questions (hosted edition), when shown
  await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("Lock Bank");
  await page.locator('input[name="item-password"]').fill("a-long-desktop-password");
  await page.getByRole("button", { name: "Save" }).click();
  await item.waitFor();

  const unlock = async () => {
    const box = page.getByLabel("Email");
    if (await box.isVisible()) await box.fill(email);
    await masterBox.fill(master);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await item.waitFor({ timeout: 60_000 });
  };

  for (let round = 1; round <= 3; round++) {
    if (round > 1) await unlock();
    const at = new URL(page.url()).pathname;
    const logAt = passkeyLog().length;
    const serverAt = wlog.length;
    const t = Date.now();
    send("lock");
    const drawn = await masterBox.waitFor({ timeout: 20_000 }).then(() => true, () => false);
    const ms = Date.now() - t;
    ok(at === "/items" && drawn && ms <= LIMIT_MS, `lock ${round} at ${at}: the sign-in screen ${drawn ? `is drawn in ${(ms / 1000).toFixed(2)} s` : "is NOT drawn after 20 s"} (limit ${LIMIT_MS / 1000} s)`);
    await pause(300);
    const lines = passkeyLog().slice(logAt);
    const asked = wlog.slice(serverAt).split("\n").filter((l) => /\b(GET|HEAD) \//.test(l) && !/ \/api\//.test(l));
    ok(/page \/items local/.test(lines) && !/page \S+ network/.test(lines) && asked.length === 0, `lock ${round}: the page comes from inside the app, the server is not asked for it`);
    if (!drawn) {
      console.log("page text:", (await page.locator("#app").textContent().catch(() => "(no answer)"))?.slice(0, 80));
      console.log("passkey.log since the lock:\n" + lines);
      console.log("pages the server was asked for:", asked);
      break;
    }
  }
} finally {
  writeFileSync(serverIndex, original);
  await browser?.close().catch(() => {});
  app?.kill();
  server?.kill();
}
console.log(failures ? `\n${failures} FAILED` : "\nall passed");
process.exit(failures ? 1 : 0);
