// #5699: the nudge for a second step (src/ui/secondhint.ts) on a local wrangler dev with a temporary D1.
//   node apps/web/test/second-hint-shots.mjs [DIR]
// Registers one account (@example.test) in the browser, checks the nudge shows above the list at PC 1280 and
// phone 390, that "Not now" hides it and it stays hidden after a reload. The temporary D1 is removed at the end.
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const shots = process.argv[2] ?? "";
if (shots) mkdirSync(shots, { recursive: true });
const serverDir = join(import.meta.dirname, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const persist = mkdtempSync(join(tmpdir(), "cap-hint-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(process.execPath, [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
  "--var", "PEPPER:" + "ab".repeat(32), "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com",
  ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "RELAY_OPENS_AT", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
let log = ""; child.stdout.on("data", (d) => (log += d)); child.stderr.on("data", (d) => (log += d));
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try { if ((await fetch(`${base}/api/health`)).ok) break; } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error("wrangler dev did not start:\n" + log);
  await new Promise((r) => setTimeout(r, 500));
}
let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const browser = await chromium.launch();
try {
  for (const [w, tag, locale] of [[1280, "pc", "en-US"], [390, "sp", "ja-JP"]]) {
    const ctx = await browser.newContext({ viewport: { width: w, height: 860 }, locale });
    const page = await ctx.newPage();
    const errs = []; page.on("pageerror", (e) => errs.push(String(e)));
    const master = "second hint shots master password 42";
    await page.goto(base + "/");
    await page.locator('button:has-text("Create an account"), button:has-text("アカウントを作る")').first().click().catch(() => {});
    await page.locator('input[type="email"]').first().fill(`hint-${tag}-${Date.now()}@example.test`);
    const pw = page.locator('input[type="password"]');
    await pw.nth(0).fill(master); await pw.nth(1).fill(master);
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.locator('form button[type="submit"]').first().click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 90_000 });
    await Promise.all([page.waitForEvent("download"), page.getByTestId("recovery-download").click()]);
    await page.getByRole("button", { name: /^(Continue|続ける|次へ)$/ }).click();
    const pc = page.getByTestId("passcode-hint");
    await pc.waitFor({ timeout: 5000 }).catch(() => {});
    if (await pc.isVisible()) {
      ok(!(await page.getByTestId("second-hint").isVisible()), `${tag}: one nudge at a time (the passcode one first)`);
      await page.getByTestId("passcode-hint-later").click();
      if (w <= 900) await page.locator("#navtg").click();
      await page.locator("aside.side").getByRole("link", { name: /^(Items|アイテム)$/ }).click();
    }
    const hint = page.getByTestId("second-hint");
    await hint.waitFor({ timeout: 20_000 }).catch(() => {});
    ok(await hint.isVisible(), `${tag}: the nudge shows for an account with no second step`);
    ok((await page.evaluate(() => document.documentElement.scrollWidth)) <= w, `${tag}: no sideways scroll`);
    await page.waitForTimeout(800);
    if (shots) await page.screenshot({ path: join(shots, `${tag}-second-hint.png`) });
    await page.getByTestId("second-hint-later").click();
    ok(!(await hint.isVisible()), `${tag}: "Not now" closes it`);
    if (w <= 900) await page.locator("#navtg").click();
    await page.locator("aside.side").getByRole("link", { name: /^(Items|アイテム)$/ }).click();
    await page.getByTestId("empty-help").waitFor();
    await page.waitForTimeout(1500);
    ok(!(await hint.isVisible()), `${tag}: after "Not now" it stays away on the next visit to the list`);
    ok(errs.length === 0, `${tag}: no page error ${errs.join(" | ")}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  await new Promise((r) => setTimeout(r, 500));
  rmSync(persist, { recursive: true, force: true });
}
process.exit(failures ? 1 : 0);
