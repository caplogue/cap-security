// Accessibility check of the web vault in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/web/test/a11y.mjs [--shots DIR]
//
// Checks on every main screen, at PC (1280) and phone (390) width:
// - the app container is not one big live region (a screen reader would read
//   the whole screen again on every change); a separate status region names
//   the screen that was opened
// - after switching screens, keyboard focus is inside the new screen (not lost
//   on <body>) and lands on the screen's heading when nothing else asks for it
// - every text box, combo box, checkbox and button has an accessible name
//   (a placeholder alone does not count)
// - no horizontal scrolling
// Also the item kinds (v0.16) on both widths: a payment card (bad card number
// refused, list shows only brand and last four digits), an address and a
// secure note, each with its own form.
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

const persist = mkdtempSync(join(tmpdir(), "cap-a11y-"));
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

/** Controls without an accessible name in the visible app (aria snapshot of #app). */
async function unnamed(page) {
  const snap = await page.locator("#app").ariaSnapshot();
  return snap
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => /^- (textbox|combobox|checkbox|button|searchbox|spinbutton)(\s*\[[^\]]*\])?(:.*)?$/.test(l) && !/^- \w+ "/.test(l));
}

async function screen(page, label, width) {
  await page.waitForTimeout(300);
  const st = await page.evaluate(() => {
    const app = document.getElementById("app");
    const a = document.activeElement;
    const status = document.querySelector('[role="status"][data-screen]');
    return {
      appLive: app?.getAttribute("aria-live") ?? null,
      focusInApp: !!a && a !== document.body && !!app?.contains(a),
      focusTag: a ? a.tagName + (a.getAttribute("name") ? `[name=${a.getAttribute("name")}]` : "") : "none",
      status: status?.textContent ?? null,
      h1: app?.querySelector("h1")?.textContent ?? null,
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });
  ok(st.appLive === null, `${width} ${label}: #app is not a live region`);
  ok(st.focusInApp, `${width} ${label}: focus is inside the screen (got ${st.focusTag})`);
  ok(!!st.status && !!st.h1 && st.status.includes(st.h1), `${width} ${label}: status names the screen ("${st.status}")`);
  const bad = await unnamed(page);
  ok(bad.length === 0, `${width} ${label}: every control has a name${bad.length ? " — " + bad.join(" | ") : ""}`);
  ok(st.overflow <= 0, `${width} ${label}: no horizontal scroll`);
  if (shots) await page.screenshot({ path: join(shots, `${width}-${label.replace(/\W+/g, "-")}.png`), fullPage: true });
}

const browser = await chromium.launch();
try {
  for (const width of [1280, 390]) {
    const ctx = await browser.newContext({ viewport: { width, height: 860 } });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const email = `a11y-${width}-${Date.now()}@example.test`;
    const master = "correct horse battery staple 42";
    await page.goto(base + "/");
    await page.getByRole("heading").first().waitFor();
    await screen(page, "sign in", width);
    await page.getByRole("button", { name: "Create an account" }).click();
    await screen(page, "register", width);
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    // audit T-12: a new vault gets a device key by default; this flow uses the password alone
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await screen(page, "recovery code", width);
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor();
    await screen(page, "item list", width);
    await page.getByRole("button", { name: "New item" }).click();
    await screen(page, "new item", width);
    await page.getByLabel("Title").fill("Example");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor();

    // ---- item kinds ----
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Type").selectOption("card");
    await page.getByLabel("Card number").waitFor();
    await screen(page, "new card", width);
    ok((await page.getByLabel("Password", { exact: true }).count()) === 0, `${width} card form has no password field`);
    await page.getByLabel("Title").fill("Main card");
    await page.getByLabel("Name on card").fill("Alice Example");
    await page.getByLabel("Card number").fill("4242 4242 4242 4241");
    await page.getByLabel("Expiry (MM/YY)").fill("08/29");
    await page.getByLabel("Security code (CVC)").fill("987");
    await page.getByRole("button", { name: "Save" }).click();
    ok(/digits do not add up/.test(await page.locator(".error").first().textContent()), `${width} card: a mistyped number is refused`);
    await page.getByLabel("Card number").fill("4242 4242 4242 4242");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor();
    const listText = await page.getByTestId("items").textContent();
    ok(listText.includes("Visa •••• 4242 08/29") && !listText.includes("4242 4242 4242 4242") && !listText.includes("987"), `${width} card: list shows brand and last four only`);
    await page.getByTestId("items").getByText("Main card").click();
    ok((await page.getByLabel("Card number").inputValue()) === "4242 4242 4242 4242" && (await page.getByLabel("Type").count()) === 0, `${width} card: reopens with its fields, kind fixed`);
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Home");
    await page.getByLabel("Type").selectOption("address");
    ok((await page.getByLabel("Title").inputValue()) === "Home", `${width} address: switching the type keeps the title`);
    await page.getByLabel("City").fill("Kyoto");
    await page.getByLabel("Country").fill("Japan");
    await screen(page, "new address", width);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor();
    ok((await page.getByTestId("items").textContent()).includes("Kyoto, Japan"), `${width} address: list shows city and country`);
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Type").selectOption("note");
    await page.getByLabel("Title").fill("Wifi");
    await page.getByLabel("Note", { exact: true }).fill("router password hunter2-long");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "New item" }).waitFor();
    const lt = await page.getByTestId("items").textContent();
    ok(lt.includes("Secure note") && !lt.includes("hunter2"), `${width} note: list hides the text`);
    // Sharing sits in the account menu and Security is a menu group: open their screens by path
    const visit = (path) =>
      page.evaluate((p) => {
        history.pushState(null, "", p);
        dispatchEvent(new PopStateEvent("popstate"));
      }, path);
    await visit("/sharing");
    await page.getByRole("heading", { name: "Your contact code" }).first().waitFor();
    await screen(page, "sharing", width);
    await visit("/security");
    await page.locator("[data-testid^='security-']").first().waitFor();
    await page.waitForTimeout(1500);
    await screen(page, "security", width);
    await page.getByRole("button", { name: "Lock" }).first().click();
    await page.getByTestId("locked").waitFor();
    await screen(page, "locked", width);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  // workerd can still hold the folder for a moment after kill (EPERM on Windows)
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
