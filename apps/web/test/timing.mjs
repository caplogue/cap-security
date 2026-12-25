// #3355 (点検書 P12・設計 D8): each unlock's steps are kept on this device and shown in Support → Diagnostics, and the
// Windows app gets the same line for passkey.log. In a real browser (Playwright + Chromium) against the real Worker
// (wrangler dev, temporary D1), with the desktop app's bridge stood in for:
//
//   npm run build -w @cap/web && node apps/web/test/timing.mjs [--shots <dir>]
//
// - creating the account signs in: one line `unlock signin …` with prelogin, kdf, login, vaults, sync and render
// - lock and unlock: one more line `unlock unlock …` with account and renew
// - the line is one the Windows app accepts (apps/desktop/src/timinglog.mjs) and holds no email, id or URL
// - the diagnostics page lists the unlocks, at most the last 20; Clear empties it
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

const persist = mkdtempSync(join(tmpdir(), "cap-timing-"));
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
const { unlockLine } = await import("../../desktop/src/timinglog.mjs");
const browser = await chromium.launch();
const master = "orchard velvet compass river 3355";
try {
  for (const width of [1280, 390]) {
    const me = `timing-${width}-${randomBytes(4).toString("hex")}@example.com`;
    const ctx = await browser.newContext({ viewport: { width, height: 900 } });
    // the Windows app's preload (apps/desktop/src/preload.cjs), with timing() kept for the test
    await ctx.addInitScript(() => {
      window.__lines = [];
      window.capDesktop = { keyWatch: false, keyUnlocked() {}, passkeySync: async () => false, mark() {}, timing: (l) => window.__lines.push(l) };
    });
    const page = await ctx.newPage();
    await page.goto(base + "/");
    await page.getByRole("button", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(me);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 }).catch(async (e) => {
      await page.screenshot({ path: join(tmpdir(), "timing-fail.png") });
      console.log(await page.locator("#app").innerText());
      throw e;
    });
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor({ timeout: 30_000 });
    let lines = await page.evaluate(() => window.__lines);
    ok(lines.length === 1 && lines[0].startsWith("unlock signin "), `${width}px sign-in: one line for the Windows app (${lines[0]})`);
    const steps = (l) => Object.fromEntries((l ?? "").split(" ").slice(2).map((p) => p.split("=")));
    const s1 = steps(lines[0]);
    ok(["total", "prelogin", "kdf", "login", "vaults", "sync", "render", "rt"].every((k) => /^\d+$/.test(s1[k] ?? "")), `${width}px sign-in: total, prelogin, kdf, login, vaults, sync, render and rt are there`);
    ok(lines.every((l) => new Set(l.split(" ").map((p) => p.split("=")[0])).size === l.split(" ").length), `${width}px each name appears once in a line`);
    ok(Number(s1.kdf) > 0 && Number(s1.total) >= Number(s1.kdf), `${width}px sign-in: kdf ${s1.kdf} ms within total ${s1.total} ms`);

    await page.getByTestId("shell-lock").click();
    await page.getByLabel("Master password").fill(master);
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await page.getByRole("button", { name: "New item" }).waitFor({ timeout: 30_000 });
    lines = await page.evaluate(() => window.__lines);
    ok(lines.length === 2 && lines[1].startsWith("unlock unlock "), `${width}px unlock: one more line (${lines[1]})`);
    const s2 = steps(lines[1]);
    ok(["prelogin", "kdf", "account", "renew", "vaults", "sync"].every((k) => /^\d+$/.test(s2[k] ?? "")), `${width}px unlock: account and renew are there`);

    ok(lines.every((l) => unlockLine(l) === l), `${width}px the lines are ones the Windows app writes into passkey.log`);
    const stored = await page.evaluate(() => localStorage.getItem("cap.timing") ?? "");
    const all = lines.join("\n") + stored;
    ok(![me, me.split("@")[0], "example.com", "localhost", "http", master, "/api/"].some((bad) => all.includes(bad)), `${width}px no email, URL or password in the lines or the kept records`);
    ok(!/[0-9a-f]{8}-[0-9a-f]{4}-|[A-Za-z0-9_-]{22,}/.test(all), `${width}px no id-like value in the lines or the kept records`);

    // Support → Diagnostics
    await page.evaluate(() => {
      history.pushState(null, "", "/support/diagnostics");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("timings").waitFor({ timeout: 10_000 });
    ok((await page.getByTestId("timing-row").count()) === 2, `${width}px diagnostics: the 2 unlocks are listed`);
    ok((await page.getByTestId("timing-lines").inputValue()).split("\n").length === 2, `${width}px diagnostics: the lines to copy`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(overflow <= 0, `${width}px diagnostics: no sideways scroll (${overflow})`);
    if (shots) await page.screenshot({ path: join(shots, `timing-${width}.png`), fullPage: true });

    // at most the last 20
    await page.evaluate(() => {
      const one = JSON.parse(localStorage.getItem("cap.timing"))[0];
      localStorage.setItem("cap.timing", JSON.stringify(Array.from({ length: 25 }, (_, i) => ({ ...one, at: one.at - i * 1000 }))));
      history.pushState(null, "", "/items");
      dispatchEvent(new PopStateEvent("popstate"));
      history.pushState(null, "", "/support/diagnostics");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("timings").waitFor();
    ok((await page.getByTestId("timing-row").count()) === 20, `${width}px diagnostics: at most the last 20`);
    await page.getByTestId("timings-clear").click();
    await page.getByTestId("timings-none").waitFor();
    ok((await page.evaluate(() => localStorage.getItem("cap.timing"))) === null, `${width}px diagnostics: Clear forgets them`);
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
console.log("timing: all passed");
