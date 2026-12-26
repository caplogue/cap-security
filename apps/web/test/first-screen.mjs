// #3349: the first screen does not wait for /api/health. In a real browser (Playwright + Chromium) against the
// real Worker (wrangler dev, temporary D1), with the health answer held back or replaced on the way:
//
//   npm run build -w @cap/web && node apps/web/test/first-screen.mjs
//
// - health 5 s late: the sign-in screen is there within 1 s; a sign-in pressed meanwhile is sent only after the answer, once
// - health says "update required": the update page takes the place of the sign-in screen
// - health brings other settings: the screen is drawn anew, what was typed and the cursor stay; the next start has them at once
// - health fails and this device has no offline copy: the sign-in screen stays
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

const persist = mkdtempSync(join(tmpdir(), "cap-first-"));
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** A page whose /api/health is answered by `answer(route)` after `ms`. */
async function open(ctx, ms, answer) {
  const page = await ctx.newPage();
  const seen = { health: 0, healthDone: 0, api: [] };
  await page.route("**/api/health", async (route) => {
    seen.health++;
    await sleep(ms);
    seen.healthDone = Date.now();
    await answer(route).catch(() => {});
  });
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.pathname.startsWith("/api/") && u.pathname !== "/api/health") seen.api.push({ at: Date.now(), path: u.pathname });
  });
  const t0 = Date.now();
  await page.goto(base + "/", { waitUntil: "commit" });
  return { page, seen, t0 };
}
const real = (route) => route.continue();
const json = (body) => (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
try {
  for (const width of [1280, 390]) {
    // ---- 1. health 5 s late ----
    {
      const ctx = await browser.newContext({ viewport: { width, height: 800 } });
      const { page, seen, t0 } = await open(ctx, 5000, real);
      await page.waitForSelector("input[type=password]", { timeout: 20000 });
      const shown = Date.now() - t0;
      ok(shown < 1000, `${width}px health 5 s late: the sign-in screen is there after ${shown} ms (under 1000)`);
      ok(seen.healthDone === 0, `${width}px health 5 s late: the screen came before the health answer`);
      await page.getByLabel("Email").fill("nobody@example.com");
      await page.getByLabel("Master password").fill("a password that opens nothing 1");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await sleep(1500);
      ok(seen.api.length === 0 && seen.healthDone === 0, `${width}px health 5 s late: a sign-in pressed before the answer sends nothing yet`);
      ok(await page.getByRole("button", { name: "Unlocking…" }).isDisabled(), `${width}px health 5 s late: the button shows it is working`);
      await page.getByRole("alert").filter({ hasText: /\S/ }).first().waitFor({ timeout: 60000 });
      const first = seen.api[0];
      ok(!!first && first.at >= seen.healthDone && seen.healthDone > 0, `${width}px health 5 s late: the sign-in went out after the answer (${first?.path})`);
      ok(seen.health === 1, `${width}px health 5 s late: health was asked once`);
      // pressed again: no second wait for health
      const n = seen.api.length;
      const t1 = Date.now();
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      for (const until = Date.now() + 3000; seen.api.length === n && Date.now() < until; ) await sleep(20);
      ok(seen.api.length > n && seen.api[n].at - t1 < 1000 && seen.health === 1, `${width}px health 5 s late: the next sign-in does not wait (${seen.api[n]?.at - t1} ms, health asked ${seen.health}×)`);
      if (shots) await page.screenshot({ path: join(shots, `first-${width}-late.png`), fullPage: true });
      await ctx.close();
    }
    // ---- 2. health says the app is too old ----
    {
      const ctx = await browser.newContext({ viewport: { width, height: 800 } });
      const { page } = await open(ctx, 1200, json({ ok: true, signup: "open", update: { platform: "android", version: "1.0.0", min: "2.0.0", store: "https://play.google.com/store/apps/details?id=x" } }));
      await page.waitForSelector("input[type=password]", { timeout: 20000 });
      await page.getByLabel("Master password").fill("typed before the answer");
      await page.getByTestId("update-required").waitFor({ timeout: 20000 });
      ok((await page.locator("input[type=password]").count()) === 0, `${width}px update required: the update page takes the place of the sign-in screen`);
      if (shots) await page.screenshot({ path: join(shots, `first-${width}-update.png`), fullPage: true });
      await ctx.close();
    }
    // ---- 3. health brings other settings ----
    {
      const ctx = await browser.newContext({ viewport: { width, height: 800 } });
      const other = { ok: true, name: "Other Vault", signup: "closed", email_verify: true, turnstile: false, sso: { on: false, required: false } };
      const { page } = await open(ctx, 1500, json(other));
      await page.waitForSelector("input[type=password]", { timeout: 20000 });
      ok((await page.getByRole("button", { name: "Create an account" }).count()) === 1, `${width}px other settings: drawn first with the defaults`);
      await page.getByLabel("Email").fill("someone@example.com");
      await page.getByLabel("Master password").fill("half typed");
      await page.evaluate(() => document.querySelector("input[name=password]").setSelectionRange(4, 4));
      await page.getByTestId("signin-resend").waitFor({ timeout: 20000 });
      ok((await page.getByRole("button", { name: "Create an account" }).count()) === 0, `${width}px other settings: the screen follows the server (sign-up closed)`);
      ok((await page.locator(".brand").textContent()) === "Other Vault", `${width}px other settings: the server's name`);
      const kept = await page.evaluate(() => {
        const a = document.activeElement;
        return { email: document.querySelector("input[name=email]").value, pw: document.querySelector("input[name=password]").value, focus: a?.getAttribute("name"), at: a?.selectionStart };
      });
      ok(kept.email === "someone@example.com" && kept.pw === "half typed", `${width}px other settings: what was typed stays`);
      ok(kept.focus === "password" && kept.at === 4, `${width}px other settings: the cursor stays (${kept.focus} @${kept.at})`);
      await page.close();
      // the next start on this device: the settings are there at once, before the answer
      const again = await open(ctx, 3000, json(other));
      await again.page.waitForSelector("input[type=password]", { timeout: 20000 });
      ok(again.seen.healthDone === 0 && (await again.page.getByRole("button", { name: "Create an account" }).count()) === 0 && (await again.page.getByTestId("signin-resend").count()) === 1, `${width}px other settings: the next start draws them at once`);
      await ctx.close();
    }
    // ---- 4. no answer, no offline copy ----
    {
      const ctx = await browser.newContext({ viewport: { width, height: 800 } });
      const { page } = await open(ctx, 800, (route) => route.abort());
      await page.waitForSelector("input[type=password]", { timeout: 20000 });
      await page.getByLabel("Master password").fill("still here");
      await sleep(1500);
      ok((await page.locator("input[name=password]").inputValue()) === "still here" && (await page.getByTestId("offline").count()) === 0, `${width}px health fails, no offline copy: the sign-in screen stays as it is`);
      await ctx.close();
    }
  }
  // ---- 5. #4344: health goes out before app.js has come; a reload asks for neither app.js nor app.css again ----
  {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    const at = {};
    page.on("request", (r) => {
      const p = new URL(r.url()).pathname;
      if (p === "/api/health" && at.health === undefined) at.health = Date.now();
    });
    page.on("requestfinished", (r) => {
      const p = new URL(r.url()).pathname;
      if (p === "/app.js" && at.js === undefined) at.js = Date.now();
    });
    // app.js held back 1.5 s: the early health is asked meanwhile, not after it
    await page.route("**/app.js*", async (route) => (await sleep(1500), route.continue()));
    await page.goto(base + "/", { waitUntil: "commit" });
    await page.waitForSelector("input[type=password]", { timeout: 20000 });
    ok(at.health !== undefined && at.js !== undefined && at.health < at.js - 1000, `#4344 health asked before app.js came (${at.js - at.health} ms ahead)`);
    await page.unroute("**/app.js*");
    const src = await page.locator('script[type="module"]').first().getAttribute("src");
    const href = await page.locator('link[rel="stylesheet"]').first().getAttribute("href");
    ok(/^\/app\.js\?v=[0-9a-f]{16}$/.test(src ?? "") && /^\/app\.css\?v=[0-9a-f]{16}$/.test(href ?? ""), `#4344 index.html names app.js and app.css with ?v= (${src} ${href})`);
    const cc = (await fetch(base + src)).headers.get("cache-control");
    const plain = (await fetch(base + "/app.js")).headers.get("cache-control");
    const wrong = (await fetch(base + "/app.js?v=0000000000000000")).headers.get("cache-control");
    ok(cc === "public, max-age=31536000, immutable" && plain === "no-cache" && wrong === "no-cache", `#4344 kept for good only under its own version (${cc} / ${plain} / ${wrong})`);
    // the reload: app.js and app.css come from the browser's own copy (transferSize 0: no request, no 304)
    await page.reload({ waitUntil: "commit" });
    await page.waitForSelector("input[type=password]", { timeout: 20000 });
    const timing = await page.evaluate(() => performance.getEntriesByType("resource").filter((e) => /\/app\.(js|css)\?v=/.test(e.name)).map((e) => ({ n: e.name.replace(/^.*\//, ""), size: e.transferSize })));
    ok(timing.length >= 2 && timing.some((e) => e.n.startsWith("app.css")) && timing.every((e) => e.size === 0), `#4344 reload: app.js and app.css from the browser's copy, no 304 (${JSON.stringify(timing)})`);
    await ctx.close();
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
console.log("first-screen: all passed");
