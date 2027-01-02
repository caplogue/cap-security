// #3366: the page shows its build, and a tab left open learns of a new one, in a real browser
// (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/version.mjs [--shots DIR]
//
// At PC (1280) and phone (390, Japanese) width: the settings pages and the account menu show the
// build (the first 7 of app.js's sha256, as /build.json lists it); a /build.json that cannot be read
// (no answer, 500, not JSON) changes nothing; the same build shows no band; another build shows the
// band, and what is being typed stays (no reload) until "Update" is pressed.
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient } from "../../../packages/core/src/index.ts";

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

const built = JSON.parse(readFileSync(join(here, "..", "dist", "build.json"), "utf8"));
const persist = mkdtempSync(join(tmpdir(), "cap-version-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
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
    const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US" });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    if (label === "phone") await page.addInitScript(() => localStorage.setItem("cap.lang", "ja"));

    // what /build.json answers: "real" | "dead" | "500" | "junk" | "new"
    let mode = "real";
    let asked = 0;
    await page.route("**/build.json", async (route) => {
      asked++;
      if (mode === "dead") return route.abort();
      if (mode === "500") return route.fulfill({ status: 500, body: "no" });
      if (mode === "junk") return route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><p>not a build.json" });
      if (mode === "new") return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...built, "app.js": "f".repeat(64) }) });
      return route.continue();
    });

    const email = `version-${label}-${Date.now()}@example.test`;
    await new CapClient(base).register(email, master);
    await page.goto(base + "/");
    await page.locator('input[type="email"]').first().fill(email);
    await page.locator('input[type="password"]').first().fill(master);
    await page.locator('input[type="password"]').first().press("Enter");
    await page.getByTestId("account-menu").waitFor({ timeout: 90_000 });

    // --- 1. the build is shown: settings page and account menu ---
    await page.evaluate(() => {
      history.pushState({}, "", "/security/devices");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    const line = page.getByTestId("security-devices").getByTestId("version-line");
    await line.waitFor({ timeout: 20_000 });
    await page.waitForFunction((want) => document.querySelector('[data-testid="security-devices"] [data-testid="version-hash"]')?.textContent === want, built["app.js"].slice(0, 7), { timeout: 20_000 }).catch(() => {});
    const lineText = (await line.innerText()).replace(/\s+/g, " ");
    ok(lineText.includes(built["app.js"].slice(0, 7)), `${label}: the settings page shows the build ${built["app.js"].slice(0, 7)} (${lineText})`);
    ok(label === "pc" ? /Version .* · Browser/.test(lineText) : /版 .* · ブラウザ/.test(lineText), `${label}: with the entry's name`);
    if (shots) await page.screenshot({ path: join(shots, `version-line-${label}.png`), fullPage: true });
    await page.getByTestId("account-menu").click();
    ok((await page.locator("details.um").getByTestId("version-hash").innerText()) === built["app.js"].slice(0, 7), `${label}: the account menu shows it too`);
    if (shots) await page.screenshot({ path: join(shots, `version-menu-${label}.png`) });
    await page.getByTestId("account-menu").click();

    // something being typed, and a mark that a reload would wipe
    await page.evaluate(() => {
      history.pushState({}, "", "/");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    const search = page.locator('input[type="search"]').first();
    await search.waitFor({ timeout: 20_000 });
    await search.fill("half typed");
    await page.evaluate(() => (window.__noReload = true));
    const lookAgain = async () => {
      const before = asked;
      await page.clock.fastForward(61_000); // past the one-minute gap between two looks
      await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await page.waitForFunction(() => true);
      for (const until = Date.now() + 10_000; asked === before && Date.now() < until; ) await new Promise((r) => setTimeout(r, 100));
      await new Promise((r) => setTimeout(r, 500));
      return asked > before;
    };
    await page.clock.install();
    const band = page.getByTestId("version-band");
    const intact = async () => (await search.inputValue()) === "half typed" && (await page.evaluate(() => window.__noReload === true));

    // --- 4. a lookup that fails changes nothing ---
    for (const m of ["dead", "500", "junk"]) {
      mode = m;
      const did = await lookAgain();
      ok(did && (await band.count()) === 0 && (await intact()), `${label}: /build.json ${m} → asked, no band, the screen as it was`);
    }
    await search.fill("half typed more");
    await search.fill("half typed");
    ok(!errors.length, `${label}: no page errors after failed lookups ${errors.join(" | ")}`);

    // --- the same build: no band ---
    mode = "real";
    ok((await lookAgain()) && (await band.count()) === 0, `${label}: the same build → no band`);

    // --- 2. another build: the band; 3. nothing is reloaded while typing ---
    mode = "new";
    await lookAgain();
    await band.waitFor({ timeout: 10_000 }).catch(() => {});
    const bandText = (await band.count()) ? await band.innerText() : "";
    ok(label === "pc" ? bandText.includes("A new version is available.") : bandText.includes("新しい版があります"), `${label}: another app.js in /build.json → the band (${bandText.replace(/\s+/g, " ")})`);
    ok(await intact(), `${label}: what was typed is still there and the page was not reloaded`);
    await page.clock.fastForward(31 * 60_000);
    ok(await page.evaluate(() => window.__noReload === true), `${label}: half an hour later still not reloaded on its own`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: no sideways scroll with the band`);
    if (shots) await page.screenshot({ path: join(shots, `version-band-${label}.png`) });

    // "Update" is the one reload
    mode = "real";
    await Promise.all([page.waitForEvent("load", { timeout: 30_000 }), page.getByTestId("version-update").click()]);
    ok(await page.evaluate(() => window.__noReload === undefined), `${label}: Update reloads the page`);
    ok(!errors.length, `${label}: no page errors ${errors.join(" | ")}`);
    await ctx.close();
  }

  // --- #3367: inside an app (the page is carried in it): /api/health says a newer app can be got ---
  const play = "https://play.google.com/store/apps/details?id=com.caplogue.capsecurity";
  for (const [label, width, newer, want] of [
    ["app pc", 1280, { platform: "desktop", version: "0.41.1", latest: "0.41.2", get: "" }, { band: true, link: null }],
    ["app phone", 390, { platform: "android", version: "0.38.0", latest: "0.39.3", get: play }, { band: true, link: play }],
    ["app phone, an address that is not a store's", 390, { platform: "android", version: "0.38.0", latest: "0.39.3", get: "https://evil.example/app.apk" }, { band: true, link: null }],
    ["app, malformed", 390, { platform: "android", version: "<img>", latest: "9" }, { band: false, link: null }],
    ["app, up to date", 390, null, { band: false, link: null }],
    // #5782: the Microsoft Store package (capDesktop.store) shows no line: the Store brings its own versions
    ["app pc, Store package", 1280, { platform: "desktop", version: "0.42.1", latest: "0.42.2", get: "https://example.com/apps/" }, { band: false, link: null, store: true }],
    ["app pc, installer", 1280, { platform: "desktop", version: "0.42.1", latest: "0.42.2", get: "https://example.com/apps/" }, { band: true, link: "https://example.com/apps/", store: false }],
  ]) {
    const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US" });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    if (width === 390) await page.addInitScript(() => localStorage.setItem("cap.lang", "ja"));
    if (want.store !== undefined) await page.addInitScript((store) => (globalThis.capDesktop = { store }), want.store);
    await page.route("**/api/health", async (route) => {
      const r = await route.fetch();
      return route.fulfill({ response: r, json: { ...(await r.json()), newer } });
    });
    await page.goto(base + "/");
    await page.locator('input[type="email"]').first().waitFor({ timeout: 30_000 });
    const band = page.getByTestId("version-band");
    if (want.band) await band.waitFor({ timeout: 10_000 }).catch(() => {});
    else await new Promise((r) => setTimeout(r, 1500));
    const text = (await band.count()) ? (await band.innerText()).replace(/\s+/g, " ") : "";
    ok(want.band ? (width === 390 ? text.includes("このアプリの新しい版があります") : text.includes("A newer version of this app is available.")) : text === "", `${label}: ${want.band ? `the band (${text})` : "no band"}`);
    const link = page.getByTestId("version-get");
    ok(want.link ? (await link.getAttribute("href")) === want.link : (await link.count()) === 0, `${label}: ${want.link ? "the button goes to the store" : "no button"}`);
    ok(await page.locator('input[type="email"]').first().isEditable(), `${label}: the sign-in screen works as before`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: no sideways scroll`);
    if (shots && want.band) await page.screenshot({ path: join(shots, `version-app-${label.replace(/[^a-z]+/g, "-")}.png`) });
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
