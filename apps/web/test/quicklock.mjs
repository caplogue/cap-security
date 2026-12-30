// #5169: the vault stays open on its device, the lock time and the 4-digit passcode, in a real browser
// (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/quicklock.mjs [--shots DIR]
//
// Checks: with nothing chosen the vault does not lock by itself (16 minutes, 10 hours) and a reload or a new
// tab finds it open; the hint to set a passcode shows once; a lock without a passcode asks for the master
// password and keeps nothing; a passcode is set, changed and removed under Security; after a lock four digits
// open the vault (also after a reload); a wrong passcode says how many tries are left and the fifth one
// leaves only the master password; a chosen time locks the vault after that long (in Japanese too, with the
// minutes in the sentence) and also while the page was closed; a lock, an unlock and a sign-out in one tab
// reach the other tab. (A key-only account: test/keeper.test.ts and e2e.mjs.)
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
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

const persist = mkdtempSync(join(tmpdir(), "cap-quicklock-"));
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function signIn(page, email) {
  await page.goto(base + "/");
  await page.locator('input[type="email"]').first().fill(email);
  await page.locator('input[type="password"]').first().fill(master);
  await page.locator('input[type="password"]').first().press("Enter");
  await page.getByTestId("account-menu").waitFor({ timeout: 90_000 });
}

const unlockedAt = (page) => page.getByTestId("account-menu");
const lockedAt = (page) => page.getByTestId("locked");
const pin = (page) => page.getByTestId("passcode");
const masterField = (page) => page.getByLabel("Master password", { exact: true });
const seen = async (loc, ms = 15_000) => {
  await loc.first().waitFor({ state: "visible", timeout: ms }).catch(() => {});
  return (await loc.count()) > 0 && (await loc.first().isVisible());
};
const gone = async (loc, ms = 10_000) => {
  await loc.first().waitFor({ state: "detached", timeout: ms }).catch(() => {});
  return (await loc.count()) === 0;
};
async function account(tag) {
  const email = `quick-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  await c.putItem(newId(), 0, { title: "Quick Bank", username: "me", password: "pw-Quick-1234" });
  return { email, c };
}
/** On the locked screen (or the sign-in screen after a reload): the master password. */
async function withMaster(page, email) {
  const mail = page.locator('input[type="email"]');
  if ((await mail.count()) && (await mail.first().isVisible()) && !(await mail.first().inputValue())) await mail.first().fill(email);
  await page.locator('input[type="password"]:not([data-testid="passcode"])').first().fill(master);
  await page.locator('input[type="password"]:not([data-testid="passcode"])').first().press("Enter");
  await unlockedAt(page).waitFor({ timeout: 90_000 });
  await kept(page);
}
/**
 * #5435: the session is kept on the device only after the account's status was read (install.ts: keeper.account),
 * which is after the list is on the screen. A page load before that finds nothing kept and shows the sign-in
 * screen. keeper.ts sets "cap.quick" once the session is written: wait for it before leaving the page.
 */
async function kept(page) {
  const mark = () => page.evaluate(() => localStorage.getItem("cap.quick"));
  const before = await mark();
  await page.waitForFunction(() => localStorage.getItem("cap.quick") === "1", null, { timeout: 60_000 }).catch((e) => {
    console.log(`the session was not kept within 60 s after the unlock [${page.url()}]`);
    throw e;
  });
  if (before !== "1") console.log(`(the session was kept a moment after the vault opened: a page load in between would have asked to sign in)`);
}
async function lockPage(page) {
  await page.goto(base + "/security/lock");
  await page.getByTestId("auto-lock").waitFor({ timeout: 60_000 }).catch(async (e) => {
    console.log(`instead of the lock settings the page said: ${(await page.locator("body").innerText().catch(() => "")).replace(/\s+/g, " ").slice(0, 600)} [${page.url()}]`);
    throw e;
  });
}
async function setPasscode(page, digits, again = digits) {
  await page.getByTestId("passcode-new").fill(digits);
  await page.getByTestId("passcode-again").fill(again);
  await page.getByTestId("passcode-save").click();
}
async function lockNow(page) {
  await page.getByTestId("shell-lock").click();
  await lockedAt(page).waitFor({ timeout: 15_000 });
}
/** Four digits: the screen sends them by itself. */
async function typePin(page, digits) {
  await pin(page).waitFor({ timeout: 15_000 });
  await pin(page).fill(digits);
}

try {
  const newCtx = (extra = {}) => browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US", serviceWorkers: "block", ...extra });
  const errors = [];
  const watch = (page) => page.on("pageerror", (e) => errors.push(String(e)));

  // ---------- 1. nothing chosen: the vault does not lock by itself, and stays open over a reload ----------
  {
    const me = await account("never");
    const ctx = await newCtx();
    let page = await ctx.newPage();
    watch(page);
    await page.clock.install();
    await signIn(page, me.email);
    await page.getByTestId("items").getByText("Quick Bank", { exact: true }).first().waitFor({ timeout: 30_000 });
    ok(await seen(page.getByTestId("passcode-hint")), "after the first unlock the page says a passcode can be set");
    if (shots) await page.screenshot({ path: join(shots, "quick-hint.png") });
    ok((await page.evaluate(() => localStorage.getItem("cap.autoLock"))) === null, "no lock time is chosen at the start");
    await page.clock.fastForward("16:00");
    await sleep(500);
    ok((await lockedAt(page).count()) === 0 && (await unlockedAt(page).count()) === 1, "16 minutes without activity: the vault is still open");
    ok((await page.getByTestId("autolock-warn").count()) === 0, "and no warning that a lock is coming");
    await page.clock.fastForward("10:00:00");
    await sleep(500);
    ok((await lockedAt(page).count()) === 0 && (await page.getByText("Quick Bank").count()) > 0, "10 hours without activity: still open");

    await page.reload();
    ok(await seen(page.getByTestId("items").getByText("Quick Bank", { exact: true }), 60_000), "a reload finds the vault open");
    ok((await masterField(page).count()) === 0 && (await pin(page).count()) === 0, "nothing is asked for after the reload");
    ok((await page.getByTestId("passcode-hint").count()) === 0, "the hint is not shown a second time");
    await page.close();
    page = await ctx.newPage();
    watch(page);
    await page.clock.install({ time: Date.now() + 7 * 24 * 3600_000 });
    await page.goto(base + "/");
    ok(await seen(page.getByTestId("items").getByText("Quick Bank", { exact: true }), 60_000), "the tab closed and opened a week later: the vault is open");

    await lockPage(page);
    ok((await page.getByTestId("auto-lock").inputValue()) === "0", "Security > Lock and passcode: the lock time shows Never");
    ok(/^Off\./.test(await page.getByTestId("passcode-status").innerText()), "and no passcode is set");
    const options = await page.getByTestId("auto-lock").locator("option").evaluateAll((o) => o.map((x) => x.value).join(","));
    ok(options === "0,5,15,30,60,240", `the times offered: ${options}`);
    if (shots) await page.screenshot({ path: join(shots, "quick-settings.png"), fullPage: true });

    // a lock without a passcode: the master password, and nothing is kept
    await lockNow(page);
    ok((await pin(page).count()) === 0 && (await masterField(page).isVisible()), "Lock without a passcode: the master password is asked for");
    ok((await page.getByText("Quick Bank").count()) === 0, "the locked screen shows no item");
    await page.reload();
    await page.locator('input[type="password"]').first().waitFor({ timeout: 60_000 });
    ok((await unlockedAt(page).count()) === 0, "a reload after the lock does not open the vault");
    await withMaster(page, me.email);
    ok(true, "the master password opens it again");
    await ctx.close();
  }

  // ---------- 2. the passcode ----------
  {
    const me = await account("pin");
    const ctx = await newCtx();
    const page = await ctx.newPage();
    watch(page);
    await signIn(page, me.email);
    ok(await seen(page.getByTestId("passcode-hint-set")), "the hint has a button to set the passcode");
    await page.getByTestId("passcode-hint-set").click();
    await page.getByTestId("auto-lock").waitFor({ timeout: 30_000 });
    ok(new URL(page.url()).pathname === "/security/lock", "it opens Security > Lock and passcode");

    await setPasscode(page, "12");
    ok(await seen(page.getByText("The passcode is 4 digits.")), "two digits are refused");
    await setPasscode(page, "2580", "2581");
    ok(await seen(page.getByText("The two passcodes are not the same.")), "two different entries are refused");
    await setPasscode(page, "2580");
    ok(await seen(page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 30_000), "the passcode is set");
    ok(/^On\./.test(await page.getByTestId("passcode-status").innerText()), "the page says a passcode is set on this device");
    ok((await page.getByTestId("passcode-save").innerText()) === "Change passcode", "the button now changes it");
    if (shots) await page.screenshot({ path: join(shots, "quick-passcode-set.png"), fullPage: true });

    await lockNow(page);
    ok(await seen(pin(page)), "Lock with a passcode: the locked screen asks for 4 digits");
    ok((await masterField(page).count()) === 0, "and not for the master password");
    if (shots) await page.screenshot({ path: join(shots, "quick-locked-passcode.png") });
    await page.reload();
    ok(await seen(pin(page), 60_000), "a reload of the locked vault: still locked, 4 digits are asked for");
    ok((await unlockedAt(page).count()) === 0, "the reload did not open it");
    await typePin(page, "2580");
    ok(await seen(unlockedAt(page), 60_000), "the 4 digits open the vault (sent without a click)");
    // the unlock comes back to the page that was locked (Security); the list is one step away
    await page.goto(base + "/");
    ok(await seen(page.getByTestId("items").getByText("Quick Bank", { exact: true }), 60_000), "the items are back");

    // the way to the master password and back
    await lockNow(page);
    await page.getByTestId("use-master").click();
    ok(await seen(masterField(page)), "Use the master password instead: the master password field");
    await page.getByTestId("use-passcode").click();
    ok(await seen(pin(page)), "Use the passcode instead: back to the 4 digits");

    // wrong tries
    await typePin(page, "0000");
    ok(await seen(page.getByText("Wrong passcode. 4 tries left.")), "a wrong passcode: 4 tries left");
    await typePin(page, "2580");
    ok(await seen(unlockedAt(page), 60_000), "the right one opens it and the count starts again");
    await lockNow(page);
    for (const left of [4, 3, 2]) {
      await typePin(page, "1111");
      ok(await seen(page.getByText(`Wrong passcode. ${left} tries left.`)), `wrong again: ${left} tries left`);
    }
    await typePin(page, "1111");
    ok(await seen(page.getByText("Wrong passcode. 1 try left, then the master password is needed.")), "the fourth wrong try says one is left");
    await typePin(page, "1111");
    ok(await seen(masterField(page)), "the fifth wrong try: the master password is asked for");
    ok((await pin(page).count()) === 0 && (await page.getByTestId("use-passcode").count()) === 0, "and the passcode is no longer offered");
    if (shots) await page.screenshot({ path: join(shots, "quick-passcode-gone.png") });
    await page.reload();
    await page.locator('input[type="password"]').first().waitFor({ timeout: 60_000 });
    ok((await pin(page).count()) === 0 && (await unlockedAt(page).count()) === 0, "after a reload too: no passcode, not open");
    await withMaster(page, me.email);
    await lockPage(page);
    ok(/^Off\./.test(await page.getByTestId("passcode-status").innerText()), "after the master password the settings say the passcode is off");

    // change and remove
    await setPasscode(page, "1357");
    await seen(page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 30_000);
    await setPasscode(page, "2468");
    await sleep(300);
    await seen(page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 30_000);
    await lockNow(page);
    await typePin(page, "1357");
    ok(await seen(page.getByText("Wrong passcode. 4 tries left.")), "after a change the old passcode is wrong");
    await typePin(page, "2468");
    ok(await seen(unlockedAt(page), 60_000), "and the new one opens the vault");
    await lockPage(page);
    await page.getByTestId("passcode-remove").click();
    ok(await seen(page.getByTestId("passcode-saved").filter({ hasText: "removed" }), 30_000), "the passcode is removed");
    await lockNow(page);
    ok((await pin(page).count()) === 0 && (await masterField(page).isVisible()), "after it was removed a lock asks for the master password");
    await ctx.close();
  }

  // ---------- 3. a chosen time ----------
  {
    const me = await account("time");
    const ctx = await newCtx();
    let page = await ctx.newPage();
    watch(page);
    await page.clock.install();
    await signIn(page, me.email);
    await lockPage(page);
    await setPasscode(page, "4321");
    await seen(page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 30_000);
    await page.getByTestId("auto-lock").selectOption("5");
    ok(await seen(page.getByTestId("auto-lock-saved").filter({ hasText: "Saved." })), "5 minutes is chosen");
    ok((await page.evaluate(() => localStorage.getItem("cap.autoLock"))) === "5", "the choice is kept on this device");
    await page.clock.fastForward("04:50");
    await sleep(500);
    ok((await lockedAt(page).count()) === 0, "4 min 50 s without activity: still open");
    await page.clock.fastForward("00:20");
    ok(await seen(lockedAt(page), 10_000), "5 minutes without activity: locked");
    ok(await seen(page.getByText("Locked after 5 minutes without activity.")), "the locked screen says why");
    ok(await seen(pin(page)), "and asks for the 4 digits");
    if (shots) await page.screenshot({ path: join(shots, "quick-locked-5min.png") });
    await typePin(page, "4321");
    ok(await seen(unlockedAt(page), 60_000), "the 4 digits open it");
    await page.reload();
    ok(await seen(unlockedAt(page), 60_000), "within the 5 minutes a reload finds it open");
    await page.close();

    // the time passes while no page is open
    page = await ctx.newPage();
    watch(page);
    await page.clock.install({ time: Date.now() + 3 * 3600_000 });
    await page.goto(base + "/");
    ok(await seen(pin(page), 60_000), "opened again after the time has passed: locked, the 4 digits are asked for");
    ok((await unlockedAt(page).count()) === 0, "it is not open");
    await typePin(page, "4321");
    ok(await seen(unlockedAt(page), 60_000), "the 4 digits open it");

    // back to never
    await lockPage(page);
    await page.getByTestId("auto-lock").selectOption("0");
    await seen(page.getByTestId("auto-lock-saved").filter({ hasText: "Saved." }));
    await page.clock.fastForward("06:00");
    await sleep(500);
    ok((await lockedAt(page).count()) === 0, "Never chosen again: 6 minutes later the vault is open");
    await ctx.close();

    // every time offered has its sentence in Japanese
    for (const m of [5, 15, 30, 60, 240]) {
      const jctx = await newCtx();
      await jctx.addInitScript((mm) => {
        localStorage.setItem("cap.lang", "ja");
        localStorage.setItem("cap.autoLock", String(mm));
      }, m);
      const jp = await jctx.newPage();
      watch(jp);
      await jp.clock.install();
      await signIn(jp, me.email);
      await jp.clock.fastForward(m * 60_000 + 20_000);
      await seen(lockedAt(jp), 10_000);
      const text = (await jp.locator("p.notice").first().innerText().catch(() => "")).trim();
      ok(text.includes(`${m} 分`) && !/Locked after/.test(text), `Japanese, ${m} minutes: ${text || "(no sentence)"}`);
      await jctx.close();
    }
  }

  // ---------- 4. two tabs ----------
  {
    const me = await account("tabs");
    const ctx = await newCtx();
    const a = await ctx.newPage();
    watch(a);
    await signIn(a, me.email);
    await lockPage(a);
    await setPasscode(a, "9090");
    await seen(a.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 30_000);
    const b = await ctx.newPage();
    watch(b);
    await b.goto(base + "/");
    ok(await seen(b.getByTestId("items").getByText("Quick Bank", { exact: true }), 60_000), "a second tab opens without asking");
    await lockNow(a);
    ok(await seen(lockedAt(b), 10_000), "Lock in one tab locks the other");
    ok(await seen(pin(b)), "the other tab asks for the 4 digits too");
    await typePin(a, "9090");
    await seen(unlockedAt(a), 60_000);
    ok(await seen(unlockedAt(b), 30_000), "opened in one tab: the other opens too");
    await a.getByTestId("account-menu").click();
    await a.locator("details.um .dd").getByRole("button", { name: "Sign out", exact: true }).click().catch(async () => {
      await a.getByRole("button", { name: "Sign out" }).first().click();
    });
    await a.locator('input[type="email"]').first().waitFor({ timeout: 30_000 });
    ok(await gone(unlockedAt(b), 15_000), "Sign out in one tab closes the other");
    await b.reload();
    await b.locator('input[type="password"]').first().waitFor({ timeout: 60_000 });
    ok((await pin(b).count()) === 0 && (await unlockedAt(b).count()) === 0, "after the sign-out nothing is kept: a reload asks to sign in");
    await ctx.close();
  }

  ok(!errors.length, `no page errors ${errors.join(" | ")}`);
} finally {
  await browser.close();
  child.kill();
  try {
    rmSync(persist, { recursive: true, force: true });
  } catch {}
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
