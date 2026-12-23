// #2482: the app built for a server whose Turnstile check runs on its own origin must let that
// frame load. Starts the app from source against the real server (nothing is registered: it only
// opens the sign-up screen), with its own --user-data-dir, and checks that the Turnstile frame is
// there and that the console shows no CSP violation.
//   CAP_VAULT_ORIGIN=https://<your vault> node scripts/copy-web.mjs && node test/prod-turnstile.mjs
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const electronPath = require("electron");
const appDir = join(dirname(fileURLToPath(import.meta.url)), "..");
const origin = readFileSync(join(appDir, "web", "origin.txt"), "utf8").trim();
const turnstile = readFileSync(join(appDir, "web", "turnstile.txt"), "utf8").trim();
if (!turnstile) throw new Error(`web/turnstile.txt is empty: build with CAP_VAULT_ORIGIN pointing at a server with Turnstile (now ${origin})`);

const env = { ...process.env, CAP_DESKTOP_LOG: "1" };
delete env.ELECTRON_RUN_AS_NODE;
delete env.CAP_VAULT_ORIGIN;
delete env.CAP_TURNSTILE_ORIGIN;
const cdpPort = 25100 + Math.floor(Math.random() * 1000);
const userData = mkdtempSync(join(tmpdir(), "cap-desk-prod-"));
let out = "";
const proc = spawn(electronPath, [appDir, `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${userData}`, "--lang=en-US"], { env, stdio: ["ignore", "pipe", "pipe"] });
proc.stdout.on("data", (d) => (out += d));
proc.stderr.on("data", (d) => (out += d));

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};
try {
  let browser;
  for (const deadline = Date.now() + 60_000; ; ) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
      break;
    } catch {
      if (Date.now() > deadline || proc.exitCode !== null) throw new Error(`the app did not open its window:\n${out}`);
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  const ctx = browser.contexts()[0];
  let page;
  for (let i = 0; !page && i < 150; i++) {
    page = ctx.pages().find((p) => p.url().startsWith(origin));
    if (!page) await new Promise((r) => setTimeout(r, 200));
  }
  if (!page) throw new Error(`no vault page:\n${out}`);
  const csp = [];
  page.on("console", (m) => /Content Security Policy|ERR_BLOCKED_BY_CSP/i.test(m.text()) && csp.push(m.text()));
  page.on("requestfailed", (r) => /BLOCKED_BY_CSP/i.test(r.failure()?.errorText ?? "") && csp.push(`${r.url()} ${r.failure().errorText}`));
  await page.getByRole("button", { name: "Create an account" }).waitFor({ timeout: 30_000 });
  await page.getByRole("button", { name: "Create an account" }).click();
  let frame;
  for (let i = 0; !frame && i < 100; i++) {
    frame = page.frames().find((f) => f.url().startsWith(turnstile));
    if (!frame) await new Promise((r) => setTimeout(r, 200));
  }
  ok(!!frame, `the Turnstile frame from ${turnstile} is on the sign-up screen`);
  if (frame) {
    await frame.waitForLoadState("load", { timeout: 20_000 }).catch(() => {});
    const loaded = await frame.evaluate(() => document.readyState).catch(() => "");
    ok(loaded === "complete" || loaded === "interactive", `the Turnstile frame loaded (${loaded || "no document"})`);
  }
  await new Promise((r) => setTimeout(r, 3000));
  ok(csp.length === 0, `no CSP violation in the console${csp.length ? `: ${csp.join(" | ")}` : ""}`);
  await browser.close().catch(() => {});
} finally {
  proc.kill();
}
console.log(failures ? `${failures} failed` : "all passed");
process.exit(failures ? 1 : 0);
