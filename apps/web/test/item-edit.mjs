// #3374 (点検 H-5〜H-7): the item editor, the auto-lock and the re-check, in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/item-edit.mjs [--shots DIR]
//
// At PC (1280) and phone (390, Japanese) width: a read-only member of a shared vault gets no field to type in;
// a save that meets a newer version keeps what was typed and a second Save keeps it; a minute before the
// auto-lock the page says so and scrolling counts as activity; a wrong password in the re-check stays in the
// dialog and a right one leaves "confirmed" on the page.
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

const persist = mkdtempSync(join(tmpdir(), "cap-itemedit-"));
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
async function openItem(page, title) {
  await page.getByTestId("items").getByText(title, { exact: true }).first().click();
  await page.locator('input[name="title"]').waitFor({ timeout: 20_000 });
}
async function account(tag) {
  const email = `item-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  return { email, c };
}

try {
  for (const [label, width] of [["pc", 1280], ["phone", 390]]) {
    const ja = label === "phone";
    const newCtx = async () => {
      const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US", serviceWorkers: "block" });
      if (ja) await ctx.addInitScript(() => localStorage.setItem("cap.lang", "ja"));
      return ctx;
    };
    const owner = await account(`owner-${label}`);
    const member = await account(`member-${label}`);
    const vault = await owner.c.createSharedVault();
    await owner.c.addVaultMember(vault, await member.c.myContactCode(), "read");
    await owner.c.putItem(newId(), 0, { title: "Shared read", username: "team", password: "pw-Shared-1234", notes: "a note" }, vault);
    const mineId = newId();
    const rev1 = await member.c.putItem(mineId, 0, { title: "Mine", username: "me", password: "pw-Mine-1234" });

    // --- 1. a read-only member gets no field to type in ---
    let ctx = await newCtx();
    let page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    await signIn(page, member.email);
    await openItem(page, "Shared read");
    const note = page.getByTestId("read-only-note");
    ok(await note.isVisible(), `${label}: a read-only item says so (${(await note.innerText().catch(() => "")).slice(0, 40)}…)`);
    const editable = await page.evaluate(() => [...document.querySelectorAll("main input, main textarea, main select, form input, form textarea, form select")]
      .filter((el) => el.type !== "hidden" && !el.disabled && !el.readOnly && el.offsetParent !== null).map((el) => el.name || el.type));
    ok(editable.length === 0, `${label}: read only → no field takes typing (${editable.join(",") || "none"})`);
    ok((await page.locator('form button[type="submit"]').count()) === 0, `${label}: read only → no Save button`);
    if (shots) await page.screenshot({ path: join(shots, `readonly-${label}.png`), fullPage: true });

    // --- 2. a conflict keeps what was typed ---
    await page.goto(base + "/");
    await page.getByTestId("items").waitFor({ timeout: 30_000 });
    await openItem(page, "Mine");
    await page.locator('input[name="title"]').fill("Mine typed here");
    await page.locator('input[name="username"]').fill("typed-user");
    await member.c.putItem(mineId, rev1, { title: "Mine changed elsewhere", username: "other", password: "pw-Mine-1234" });
    await page.locator('form button[type="submit"]').click();
    const latestBtn = page.getByTestId("open-latest");
    await latestBtn.waitFor({ state: "visible", timeout: 20_000 }).catch(() => {});
    const errText = await page.locator("form").innerText();
    ok(errText.includes(ja ? "入力した内容はこのまま残って" : "Your edit is still here"), `${label}: conflict → says the edit is kept and how to go on`);
    ok((await page.locator('input[name="title"]').inputValue()) === "Mine typed here" && (await page.locator('input[name="username"]').inputValue()) === "typed-user", `${label}: conflict → the typed fields are still there`);
    if (shots) await page.screenshot({ path: join(shots, `conflict-${label}.png`), fullPage: true });
    await page.locator('form button[type="submit"]').click();
    await page.locator('input[name="title"]').waitFor({ state: "detached", timeout: 20_000 }).catch(() => {});
    const after = (await member.c.sync()).items.find((i) => i.id === mineId);
    ok(after?.body?.title === "Mine typed here" && after?.body?.username === "typed-user", `${label}: Save again keeps the typed version (${after?.body?.title})`);
    ok(!errors.length, `${label}: no page errors ${errors.join(" | ")}`);
    await ctx.close();

    // --- 3. the lock says it is coming, and scrolling counts as activity ---
    ctx = await newCtx();
    // #5169: the vault locks by itself only when a time is chosen (here: 15 minutes)
    await ctx.addInitScript(() => localStorage.setItem("cap.autoLock", "15"));
    page = await ctx.newPage();
    await page.clock.install();
    await signIn(page, member.email);
    const warn = page.getByTestId("autolock-warn");
    ok(!(await warn.isVisible()), `${label}: no lock warning right after unlocking`);
    await page.clock.fastForward("14:05");
    await warn.waitFor({ timeout: 10_000 }).catch(() => {});
    ok(await warn.isVisible(), `${label}: a minute before the lock, the page says it is coming (${(await warn.innerText().catch(() => "")).replace(/\s+/g, " ").slice(0, 50)}…)`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: the warning makes no sideways scroll`);
    const keepText = await page.getByTestId("autolock-keep").innerText();
    ok(keepText === (ja ? "まだロックしない" : "Do not lock yet"), `${label}: the button says what it does (${keepText})`);
    if (shots) await page.screenshot({ path: join(shots, `autolock-${label}.png`) });
    await page.mouse.move(Math.floor(width / 2), 500);
    await page.mouse.wheel(0, 300);
    await warn.waitFor({ state: "detached", timeout: 5_000 }).catch(() => {});
    ok((await warn.count()) === 0, `${label}: scrolling takes the warning away`);
    await page.clock.fastForward("01:30");
    ok((await page.getByTestId("account-menu").count()) === 1 && (await page.getByTestId("items").count()) === 1, `${label}: after scrolling, the vault is still open past the old deadline`);
    await page.clock.fastForward("15:30");
    await page.getByTestId("items").waitFor({ state: "detached", timeout: 10_000 }).catch(() => {});
    ok((await page.getByTestId("items").count()) === 0, `${label}: with no activity at all it still locks`);
    await ctx.close();

    // --- 4. the re-check keeps its outcome on the page ---
    ctx = await newCtx();
    page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("dialog", (d) => d.accept()); // #3375: changing a role asks first
    let asked = 0, withKey = 0;
    await page.route(/\/api\/vaults\/[^/]+\/members\/[^/]+$/, async (route) => {
      if (route.request().method() !== "PATCH") return route.continue();
      if (route.request().headers()["x-cap-reauth"]) {
        withKey++;
        return route.continue();
      }
      asked++;
      return route.fulfill({ status: 403, contentType: "application/json", body: '{"error":"reauth required","reason":"context changed"}' });
    });
    await signIn(page, owner.email);
    await page.goto(`${base}/sharing/vaults/${vault}`);
    const roleSel = page.locator(`select[aria-label*="${member.email}"]`);
    await roleSel.waitFor({ timeout: 30_000 });
    await roleSel.selectOption("write");
    const dlg = page.getByTestId("reauth");
    await dlg.waitFor({ timeout: 20_000 });
    await page.getByTestId("reauth-password").fill("not the password at all");
    await page.getByTestId("reauth-submit").click();
    const st = page.getByTestId("reauth-status");
    await st.filter({ hasText: ja ? "違います" : "not the master password" }).waitFor({ timeout: 30_000 }).catch(() => {});
    ok((await dlg.isVisible()) && (await st.innerText()).includes(ja ? "違います" : "not the master password"), `${label}: a wrong password → the dialog stays and says so (${await st.innerText()})`);
    if (shots) await page.screenshot({ path: join(shots, `reauth-wrong-${label}.png`) });
    await page.getByTestId("reauth-password").fill(master);
    await page.getByTestId("reauth-submit").click();
    await dlg.waitFor({ state: "detached", timeout: 30_000 }).catch(() => {});
    const done = page.getByTestId("reauth-done");
    await done.waitFor({ timeout: 10_000 }).catch(() => {});
    ok((await dlg.count()) === 0 && (await done.isVisible()), `${label}: the right password → the page says it was confirmed (${(await done.innerText().catch(() => "")).slice(0, 40)})`);
    await sleep(1500);
    const role = (await owner.c.vaultMembers(vault)).find((m) => m.email === member.email)?.role;
    ok(asked === 1 && withKey >= 1 && role === "write", `${label}: the change went through after the check (asked ${asked}, sent again ${withKey}, role ${role})`);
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
