// #5707 (MASA 1.1.2.1, MASTG-TEST-0006): a numeric secret (card number, CVC) must not be learnt by the keyboard.
// In the Android app (user agent CAPSecurityAndroid/) it is type=password + inputmode=numeric while hidden
// (= numberPassword: Chromium keeps the keyboard from learning it); "Show" makes it text and hiding makes it a
// password field again. In a browser it stays masked text, so the card form holds no password field for the
// browser to offer to save. In a real browser (Playwright + Chromium) against the real Worker (wrangler dev,
// temporary D1):
//
//   npm run build -w @cap/web && node apps/web/test/numsecret.mjs [--shots <dir>]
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

const persist = mkdtempSync(join(tmpdir(), "cap-numsec-"));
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
const master = "orchard velvet compass river 5707";
const androidUA = (await (await browser.newContext()).newPage().then(async (p) => { const ua = await p.evaluate(() => navigator.userAgent); await p.context().close(); return ua; })) + " CAPSecurityAndroid/0.41.0";
const attrs = (loc) => loc.evaluate((el) => ({ type: el.type, inputmode: el.getAttribute("inputmode"), autocomplete: el.getAttribute("autocomplete"), masked: el.classList.contains("masked") }));
const showOf = (page, name) => page.locator(`label.field:has(input[name="${name}"])`).getByRole("button", { name: /^(Show|Hide)$/ });
try {
  for (const width of [1280, 390]) {
    for (const where of ["android", "browser"]) {
      const ctx = await browser.newContext({ viewport: { width, height: 900 }, ...(where === "android" ? { userAgent: androidUA } : {}) });
      if (where === "android")
        await ctx.addInitScript(() => {
          const bridge = (name) => {
            const ls = [];
            window[name] = { postMessage: () => setTimeout(() => ls.forEach((f) => f({ data: "ok" })), 30), addEventListener: (t, f) => t === "message" && ls.push(f) };
          };
          bridge("CAPSave");
          bridge("CAPClip");
        });
      const page = await ctx.newPage();
      page.on("dialog", (d) => void d.accept());
      await page.goto(base + "/");
      await page.getByRole("button", { name: "Create an account" }).click();
      await page.getByLabel("Email").fill(`numsec-${width}-${where}-${randomBytes(3).toString("hex")}@example.com`);
      await page.getByLabel("Master password", { exact: true }).fill(master);
      await page.getByLabel("Repeat master password").fill(master);
      await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
      await page.getByRole("button", { name: "Create account" }).click();
      await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
      await page.getByTestId("recovery-download").click();
      await page.getByRole("button", { name: "Continue" }).click();
      await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
      await page.getByRole("button", { name: "New item" }).click();
      const pw = await attrs(page.locator('input[name="item-password"]'));
      ok(pw.type === "text" && pw.masked, `${width}px ${where}: the item's password field stays masked text (${JSON.stringify(pw)})`);
      await page.getByLabel("Type").selectOption("card");
      await page.getByLabel("Card number").waitFor();
      const num = await attrs(page.getByLabel("Card number"));
      const cvc = await attrs(page.getByLabel("Security code (CVC)"));
      const exp = await attrs(page.getByLabel("Expiry (MM/YY)"));
      if (where === "android") {
        ok(num.type === "password" && num.inputmode === "numeric" && num.autocomplete === "off" && !num.masked, `${width}px android: the card number is type=password + inputmode=numeric while hidden (${JSON.stringify(num)})`);
        ok(cvc.type === "password" && cvc.inputmode === "numeric", `${width}px android: the CVC too (${JSON.stringify(cvc)})`);
      } else {
        ok(num.type === "text" && num.masked && num.inputmode === "numeric", `${width}px browser: the card number stays masked text (${JSON.stringify(num)})`);
        ok(cvc.type === "text" && cvc.masked, `${width}px browser: the CVC too (${JSON.stringify(cvc)})`);
        ok((await page.locator('form input[type="password"]').count()) === 0, `${width}px browser: the card form has no password field for the browser to offer to save`);
      }
      ok(exp.type === "text" && !exp.masked, `${width}px ${where}: the expiry (not secret) is plain text`);
      await page.getByLabel("Title").fill("Main card");
      await page.getByLabel("Card number").fill("4242 4242 4242 4242");
      await page.getByLabel("Security code (CVC)").fill("987");
      await showOf(page, "card_number").click();
      const shown = await attrs(page.getByLabel("Card number"));
      ok(shown.type === "text" && !shown.masked && (await page.getByLabel("Card number").inputValue()) === "4242 4242 4242 4242", `${width}px ${where}: Show makes it readable text and keeps the number (${JSON.stringify(shown)})`);
      if (shots && where === "android") await page.screenshot({ path: join(shots, `numsecret-${width}.png`), fullPage: true });
      await showOf(page, "card_number").click();
      const hidden = await attrs(page.getByLabel("Card number"));
      ok(where === "android" ? hidden.type === "password" : hidden.type === "text" && hidden.masked, `${width}px ${where}: hiding it again masks it the same way (${JSON.stringify(hidden)})`);
      await page.getByRole("button", { name: "Save" }).click();
      await page.getByRole("button", { name: "New item" }).waitFor();
      await page.getByTestId("items").getByText("Main card").click();
      ok((await page.getByLabel("Card number").inputValue()) === "4242 4242 4242 4242" && (await page.getByLabel("Security code (CVC)").inputValue()) === "987", `${width}px ${where}: the card is saved and reopens with its number and CVC`);
      const again = await attrs(page.getByLabel("Card number"));
      ok(where === "android" ? again.type === "password" : again.masked, `${width}px ${where}: reopened, it is hidden again (${JSON.stringify(again)})`);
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
console.log("numsecret: all passed");
