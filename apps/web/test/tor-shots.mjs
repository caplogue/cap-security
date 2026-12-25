// A browser without WebAuthn (Tor Browser turns it off): the sign-in screen has no passkey button and says
// how to get in; an account with a security key gets the approve link and finishes once another browser,
// where the key works, approves. Screenshots at PC and phone width.
//   npm run build -w @cap/web && node apps/web/test/tor-shots.mjs [DIR]
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const require = createRequire(import.meta.url);
const { chromium, devices } = require("playwright");

const shots = process.argv[2] ?? "";
const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

const persist = mkdtempSync(join(tmpdir(), "cap-tor-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 24000 + Math.floor(Math.random() * 2000);
const base = `http://localhost:${port}`;
const child = spawn(process.execPath, [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
  ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]),
  "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com", "--var", `PUBLIC_ORIGIN:${base}`,
  "--show-interactive-dev-session=false"], { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try { if ((await fetch(`${base}/api/health`)).ok) break; } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(log);
  await new Promise((r) => setTimeout(r, 500));
}

// what Tor Browser looks like to the page: security.webauth.webauthn = false removes the API
const noWebAuthn = () => {
  delete window.PublicKeyCredential;
  Object.defineProperty(navigator, "credentials", { value: undefined, configurable: true });
};

const browser = await chromium.launch();
let failed = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failed++; };
const shot = (p, name, full = true) => (shots ? p.screenshot({ path: join(shots, name), fullPage: full }) : null);
try {
  // an account with a security key, made in a browser where WebAuthn works (virtual authenticator)
  const email = `tor-${Date.now()}@example.test`;
  const master = "correct horse battery staple 42";
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await ctx.newPage();
  page.on("dialog", (d) => d.accept());
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: false, hasUserVerification: false, automaticPresenceSimulation: true },
  });
  await page.goto(base + "/");
  ok(await page.getByRole("button", { name: "Sign in with a passkey" }).isVisible(), "WebAuthn on: the passkey button is there");
  ok(!(await page.getByTestId("no-passkeys").count()), "WebAuthn on: no Tor notice");
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  const side = page.locator("aside.side");
  const fold = side.locator("details.fold").filter({ has: page.locator("summary .lb", { hasText: /^Security$/ }) });
  if (!(await fold.evaluate((d) => d.open))) await fold.locator("summary").click();
  await fold.getByRole("link", { name: "Second step", exact: true }).click();
  await page.locator('input[name="key-master"]').waitFor({ timeout: 30_000 });
  await page.locator('input[name="key-name"]').fill("Test key");
  await page.locator('input[name="key-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key" }).click();
  await page.getByTestId("security-keys").getByText("Test key").waitFor({ timeout: 30_000 });
  ok(true, "security key added in the WebAuthn browser");

  for (const [opts, tag] of [[{ viewport: { width: 1280, height: 860 } }, "pc"], [{ ...devices["iPhone 13"] }, "phone"]]) {
    const tctx = await browser.newContext(opts);
    await tctx.addInitScript(noWebAuthn);
    const t = await tctx.newPage();
    const errors = [];
    t.on("pageerror", (e) => errors.push(String(e)));
    t.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    await t.goto(base + "/");
    await t.getByLabel("Email").waitFor();
    ok(!(await t.getByRole("button", { name: /passkey/i }).count()), `${tag}: no passkey button without WebAuthn`);
    ok(await t.getByTestId("no-passkeys").isVisible(), `${tag}: the notice says to use the master password and the approve link`);
    await t.getByLabel("Email").fill(email);
    await t.getByLabel("Master password").fill(master);
    await shot(t, `${tag}-tor-signin.png`);
    await t.getByRole("button", { name: "Sign in", exact: true }).click();
    await t.getByTestId("approve-elsewhere").waitFor({ timeout: 60_000 });
    const link = await t.getByLabel("Approve link").inputValue();
    ok(/#approve=[A-Za-z0-9_-]{43}$/.test(link), `${tag}: the approve link is shown`);
    await shot(t, `${tag}-tor-approve.png`);
    ok(!(await t.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), `${tag}: no horizontal scroll`);
    // the owner opens the link where the key works and touches it
    await page.goto("about:blank");
    await page.goto(link);
    await page.getByRole("button", { name: "Touch my security key" }).click();
    await page.getByRole("heading", { name: "Sign-in approved" }).waitFor({ timeout: 30_000 });
    // the Tor-like browser finishes by itself
    await t.getByTestId("account-menu").waitFor({ timeout: 30_000 });
    ok(true, `${tag}: signed in after the approval elsewhere`);
    ok(errors.filter((e) => !/status of 401/.test(e)).length === 0, `${tag}: no page errors${errors.length ? ": " + errors.join(" | ") : ""}`);
    await tctx.close();
  }
  if (shots) await page.screenshot({ path: join(shots, "pc-approved.png") });
} finally {
  await browser.close();
  child.kill("SIGTERM");
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failed ? `\n${failed} check(s) failed` : "\nall checks passed");
process.exit(failed ? 1 : 0);
