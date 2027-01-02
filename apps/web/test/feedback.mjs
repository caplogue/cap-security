// #3375: the second step, security keys and sharing screens answer a press at once and say what
// went wrong, in a real browser (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/feedback.mjs [--shots DIR]
//
// At PC (1280, English) and phone (390, Japanese) width: changing a member's role asks first and
// shows "Changing the role…"; Check code, New backup codes and turning the authenticator app off show
// that they are working within 0.3 s (the server is slowed down here); the approve page says
// "cannot reach the server" when the network fails, and "expired" only when the server says so.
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

const persist = mkdtempSync(join(tmpdir(), "cap-feedback-"));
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
const T = {
  en: { off: "Turning off…", codes: "Making new codes…", check: "Checking…", role: "Changing the role…", offline: "Cannot reach the server", expired: "has expired", ask: "Change the role of" },
  ja: { off: "オフにしています", codes: "回復用コードを作り直しています", check: "点検しています", role: "役割を変えています", offline: "サーバーにつながりません", expired: "期限", ask: "の役割を" },
};
// clicks (or changes) in the page and counts the ms until `sel` shows `text` (or exists)
// act is a statement run in the page; a value it needs comes in as arg (passed as data, never spliced into the code)
const until = (page, act, sel, text, arg) =>
  page.evaluate(
    ([act, sel, text, arg]) =>
      new Promise((res) => {
        const t0 = performance.now();
        const seen = () => {
          const el = document.querySelector(sel);
          return el && (!text || (el.textContent || "").includes(text));
        };
        (0, eval)(`(arg) => { ${act} }`)(arg);
        const tick = () => (seen() ? res(performance.now() - t0) : performance.now() - t0 > 3000 ? res(9999) : requestAnimationFrame(tick));
        tick();
      }),
    [act, sel, text, arg],
  );
const slow = (page, re, ms = 1500) =>
  page.route(re, async (route) => {
    await new Promise((r) => setTimeout(r, ms));
    try {
      await route.continue();
    } catch {}
  });

try {
  for (const [label, width] of [["pc", 1280], ["phone", 390]]) {
    const ja = label === "phone";
    const L = ja ? T.ja : T.en;
    const emailA = `fb-a-${label}-${Date.now()}@example.test`;
    const emailB = `fb-b-${label}-${Date.now()}@example.test`;
    const a = new CapClient(base);
    await a.register(emailA, master);
    await a.login(emailA, master);
    const b = new CapClient(base);
    const bReg = await b.register(emailB, master);
    await b.login(emailB, master);
    const vid = await a.createSharedVault();
    await a.addVaultMember(vid, await b.myContactCode(), "write", { how: "code+voice" });

    const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US", serviceWorkers: "block" });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    if (ja) await page.addInitScript(() => localStorage.setItem("cap.lang", "ja"));
    await page.goto(base + "/");
    await page.locator('input[type="email"]').first().fill(emailA);
    await page.locator('input[type="password"]').first().fill(master);
    await page.locator('input[type="password"]').first().press("Enter");
    await page.getByTestId("account-menu").waitFor({ timeout: 90_000 });
    // the page's confirm(): answered here, and the question kept
    await page.evaluate(() => {
      window.__asked = [];
      window.__answer = true;
      window.confirm = (m) => (window.__asked.push(String(m)), window.__answer);
    });

    // --- H-8: changing a role asks first, cancelling keeps the role, the change shows at once ---
    await page.goto(`${base}/sharing/vaults/${vid}`);
    await page.evaluate(() => {
      window.__asked = [];
      window.__answer = false;
      window.confirm = (m) => (window.__asked.push(String(m)), window.__answer);
    });
    const sel = `[data-member="${bReg.accountId}"] select`;
    await page.locator(sel).waitFor({ timeout: 30_000 });
    let roleCalls = 0;
    page.on("request", (r) => r.method() !== "GET" && r.url().includes(`/members/${bReg.accountId}`) && roleCalls++);
    await page.evaluate((s) => {
      const el = document.querySelector(s);
      el.value = "read";
      el.dispatchEvent(new Event("change"));
    }, sel);
    const asked = await page.evaluate(() => window.__asked);
    ok(asked.length === 1 && asked[0].includes(emailB), `${label}: changing a role asks first (${asked[0]?.slice(0, 50)})`);
    ok((await page.locator(sel).inputValue()) === "write" && roleCalls === 0, `${label}: "cancel" keeps the role and sends nothing`);
    await slow(page, new RegExp(`/api/vaults/[^/]+/members/${bReg.accountId}$`));
    await page.evaluate(() => (window.__answer = true));
    const roleMs = await until(page, `const el=document.querySelector(${JSON.stringify(sel)});el.value="read";el.dispatchEvent(new Event("change"))`, '[data-testid="role-saving"]', L.role);
    ok(roleMs <= 300, `${label}: "${L.role}" shows ${Math.round(roleMs)} ms after the change (≤ 300)`);
    if (shots) await page.screenshot({ path: join(shots, `role-${label}.png`), fullPage: true });
    await page.locator('[data-testid="role-saving"]').waitFor({ state: "detached", timeout: 15_000 });
    ok((await page.locator(sel).inputValue()) === "read" && roleCalls === 1, `${label}: the role is changed once`);

    // --- H-9: "Check code" shows it is checking ---
    await slow(page, /\/api\/contacts\//);
    await page.locator('input[name="member-code"]').fill(await b.myContactCode());
    const checkMs = await until(page, `[...document.querySelectorAll('.add-member button')].find((x)=>x.closest('.row')).click()`, ".add-member .row button:disabled", L.check);
    ok(checkMs <= 300, `${label}: "${L.check}" shows ${Math.round(checkMs)} ms after Check code (≤ 300)`);

    // --- H-9: the second step page: new backup codes, turning the app off ---
    const setup = await a.setupTotp(emailA, master);
    const { totpCode } = await import("../../../packages/core/src/totp.ts");
    await a.enableTotp((await totpCode(setup.otpauth)).code);
    await page.goto(`${base}/security/keys`);
    await page.evaluate(() => {
      window.__answer = true;
      window.confirm = () => true;
    });
    await page.locator('input[name="second-master"]').waitFor({ timeout: 30_000 });
    await page.locator('input[name="second-master"]').fill(master);
    await slow(page, /\/api\/backup-codes$/);
    const renewBtn = ja ? "回復用コードを作り直す" : "New backup codes";
    await page.getByRole("button", { name: renewBtn, exact: true }).waitFor({ timeout: 30_000 });
    const codesMs = await until(page, "[...document.querySelectorAll('button')].find((x)=>x.textContent.trim()===arg).click()", "button:disabled", L.codes, renewBtn);
    ok(codesMs <= 300, `${label}: "${L.codes}" shows ${Math.round(codesMs)} ms after New backup codes (≤ 300)`);
    await page.locator('input[name="second-master"]').waitFor({ timeout: 30_000 });
    await page.waitForFunction(() => ![...document.querySelectorAll("button")].some((x) => x.disabled && x.closest('[data-testid="totp-section"], .section')), null, { timeout: 15_000 }).catch(() => {});
    await page.locator('[data-testid="totp-section"] button.danger').waitFor({ timeout: 15_000 });
    await page.locator('input[name="second-master"]').fill(master);
    await slow(page, /\/api\/totp\/remove$/);
    const offMs = await until(page, `document.querySelector('[data-testid="totp-section"] button.danger').click()`, '[data-testid="totp-section"] button:disabled', L.off);
    ok(offMs <= 300, `${label}: "${L.off}" shows ${Math.round(offMs)} ms after turning the app off (≤ 300)`);
    if (shots) await page.screenshot({ path: join(shots, `second-${label}.png`), fullPage: true });

    // --- H-9: the approve page tells "no connection" apart from "expired" ---
    const fake = "x".repeat(43);
    await page.route(/\/api\/login\/2fa\//, (route) => route.abort());
    await page.goto(`${base}/#approve=${fake}`);
    await page.getByTestId("approve-offline").waitFor({ timeout: 30_000 });
    const off = await page.getByTestId("approve-offline").innerText();
    ok(off.includes(L.offline) && !off.includes(L.expired), `${label}: no connection on the approve page says so, not "expired" (${off.slice(0, 40)})`);
    if (shots) await page.screenshot({ path: join(shots, `approve-offline-${label}.png`), fullPage: true });
    await page.unroute(/\/api\/login\/2fa\//);
    await page.getByTestId("approve-retry").click();
    await page.locator(".notice").filter({ hasText: L.expired }).waitFor({ timeout: 30_000 });
    ok(true, `${label}: "Try again" asks again; an unknown request then says it has expired`);

    const width2 = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
    ok(width2, `${label}: no horizontal scroll`);
    ok(errors.length === 0, `${label}: no page errors ${errors.join(" | ").slice(0, 200)}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  rmSync(persist, { recursive: true, force: true });
}
console.log(failures ? `${failures} FAILED` : "all passed");
process.exit(failures ? 1 : 0);
