// #3372: sign-up and the email reminder have no dead ends, in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/signup-hints.mjs [--shots DIR]
//
// At PC (1280) and phone (390, Japanese) width: the register form says the master password's rules
// before sending; the security check says it is loading until it comes; "I have confirmed it" keeps
// the reminder when the check fails (no connection, 500) or says "not yet"; an empty vault says what
// to do next.
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient, newId } from "../../../packages/core/src/index.ts";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const persist = mkdtempSync(join(tmpdir(), "cap-signup-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com",
    ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]),
    "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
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

const browser = await chromium.launch();
const master = "correct horse battery staple 42";
try {
  for (const [label, width] of [["pc", 1280], ["phone", 390]]) {
    const ja = label === "phone";
    // no service worker: it would fetch the check's frame itself, past the stand-in below
    const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US", serviceWorkers: "block" });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    if (ja) await page.addInitScript(() => localStorage.setItem("cap.lang", "ja"));
    // this server asks for the security check and for a confirmed address (the answers are played here)
    await page.route("**/api/health", async (route) => {
      try {
        const r = await route.fetch();
        await route.fulfill({ response: r, json: { ...(await r.json()), turnstile: true, email_verify: true } });
      } catch {
        /* the page moved on before the answer */
      }
    });
    // the check's frame: first an empty page (as while Cloudflare's script loads), a height of its own two seconds later
    await page.route(/\/turnstile\?/, (route) =>
      route.fulfill({ status: 200, contentType: "text/html", headers: { "cross-origin-embedder-policy": "require-corp", "cross-origin-resource-policy": "same-origin" }, body: "<!doctype html><title>Check</title><script>parent.postMessage({capTurnstileHeight:0},location.origin);setTimeout(()=>parent.postMessage({capTurnstileHeight:90},location.origin),2000)</script>" }),
    );
    // what GET /api/account says about the address: "no" | "yes" | "dead" | "500"
    let mail = "no";
    let asked = 0;
    await page.route(/\/api\/account$/, async (route) => {
      if (route.request().method() !== "GET") return route.continue();
      asked++;
      if (mail === "dead") return route.abort();
      if (mail === "500") return route.fulfill({ status: 500, contentType: "application/json", body: '{"error":"internal"}' });
      try {
        const r = await route.fetch();
        await route.fulfill({ response: r, json: { ...(await r.json()), email_verified: mail === "yes" } });
      } catch {
        /* the page moved on before the answer */
      }
    });

    // --- 1. the rules of the master password are on the form before anything is sent ---
    await page.goto(base + "/");
    await page.getByRole("button", { name: ja ? "アカウントを作る" : "Create an account" }).click();
    // the form is drawn anew once the server has said it asks for the security check
    await page.locator("iframe.turnstile").waitFor({ timeout: 30_000 });
    const rules = page.getByTestId("pw-rules");
    await rules.waitFor({ timeout: 20_000 });
    const rulesText = await rules.innerText();
    ok(ja ? rulesText.includes("12 文字以上") : rulesText.includes("Use at least 12 characters") && rulesText.includes("data breach"), `${label}: the register form says the rules before sending (${rulesText.slice(0, 40)}…)`);
    ok(await page.evaluate(() => {
      const r = document.querySelector('[data-testid="pw-rules"]').getBoundingClientRect();
      const pw = document.querySelectorAll('input[type="password"]');
      return r.top >= pw[0].getBoundingClientRect().bottom && r.bottom <= pw[1].getBoundingClientRect().top;
    }), `${label}: right under the master password field`);

    // --- 2. the security check's frame says it is loading ---
    const wait = page.getByTestId("turnstile-wait");
    ok((await wait.isVisible()) && (await wait.innerText()).includes(ja ? "読み込んでいます" : "Loading the security check"), `${label}: the security check shows a waiting line until it comes`);
    ok(await page.evaluate(() => document.querySelector('[data-testid="turnstile-wait"]').getBoundingClientRect().bottom <= document.querySelector("iframe.turnstile").getBoundingClientRect().top + 1), `${label}: the line is above the frame`);
    if (shots) await page.screenshot({ path: join(shots, `signup-${label}.png`), fullPage: true });
    // the frame speaking (its own height, as the server's /turnstile page posts it once the check is drawn) takes the line away
    await page.evaluate(() => (window.__checkCame = true));
    await wait.waitFor({ state: "hidden", timeout: 5000 }).catch(() => {});
    ok(!(await wait.isVisible()), `${label}: the line goes when the check has come`);

    // --- 4. an empty vault says what to do next; 3. the reminder stays when the check fails ---
    const email = `signup-${label}-${Date.now()}@example.test`;
    await new CapClient(base).register(email, master);
    await page.goto(base + "/");
    await page.locator('input[type="email"]').first().fill(email);
    await page.locator('input[type="password"]').first().fill(master);
    await page.locator('input[type="password"]').first().press("Enter");
    await page.getByTestId("account-menu").waitFor({ timeout: 90_000 });
    const help = page.getByTestId("empty-help");
    await help.waitFor({ timeout: 20_000 });
    const helpText = await help.innerText();
    ok(ja ? helpText.includes("新しいアイテム") && helpText.includes("取り込") : helpText.includes("Press New item") && helpText.includes("Import"), `${label}: the empty list says what to do next (${helpText.replace(/\s+/g, " ").slice(0, 60)}…)`);

    const banner = page.getByTestId("email-unverified");
    await banner.waitFor({ timeout: 20_000 });
    const confirm = banner.getByRole("button", { name: ja ? /確認しました/ : "I have confirmed it" });
    for (const [m, want] of [["dead", ja ? "確かめられませんでした" : "Could not check just now"], ["500", ja ? "確かめられませんでした" : "Could not check just now"], ["no", ja ? "まだ確認できていません" : "Not confirmed yet"]]) {
      mail = m;
      const before = asked;
      await confirm.click();
      await banner.locator('[role="status"]').filter({ hasText: want }).waitFor({ timeout: 10_000 }).catch(() => {});
      const said = (await banner.count()) ? await banner.locator('[role="status"]').innerText() : "(the reminder is gone)";
      ok(asked > before && (await banner.isVisible()) && said.includes(want), `${label}: "I have confirmed it" with the check ${m} → the reminder stays and says why (${said})`);
    }
    if (shots) await page.screenshot({ path: join(shots, `email-banner-${label}.png`), fullPage: true });
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: no sideways scroll`);
    mail = "yes";
    await confirm.click();
    await banner.waitFor({ state: "detached", timeout: 10_000 }).catch(() => {});
    ok((await banner.count()) === 0, `${label}: confirmed → the reminder goes`);

    // the next step from the empty list: Import opens; with an item the help is gone
    await page.getByTestId("empty-import").click();
    await page.getByTestId("security-import").waitFor({ timeout: 20_000 }).catch(() => {});
    ok((await page.getByTestId("security-import").count()) === 1, `${label}: Import in the empty list opens the import page`);
    const owner = new CapClient(base);
    await owner.login(email, master);
    await owner.putItem(newId(), 0, { title: "First", username: "a", password: "pw-First-1234" });
    await page.goto(base + "/");
    // the tab may still be open (kept for a reload) or ask for the master password again
    const first = page.getByTestId("items").locator("li").first();
    const pwAgain = page.locator('input[type="password"]').first();
    await Promise.race([first.waitFor({ timeout: 60_000 }), pwAgain.waitFor({ timeout: 60_000 })]).catch(() => {});
    if (!(await first.count())) {
      if (await page.locator('input[type="email"]').count()) await page.locator('input[type="email"]').first().fill(email);
      await pwAgain.fill(master);
      await pwAgain.press("Enter");
    }
    await first.waitFor({ timeout: 90_000 });
    ok(!(await page.getByTestId("empty-help").isVisible()), `${label}: with an item the help is not shown`);
    ok(!errors.length, `${label}: no page errors ${errors.join(" | ")}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  try {
    rmSync(persist, { recursive: true, force: true });
  } catch {}
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
