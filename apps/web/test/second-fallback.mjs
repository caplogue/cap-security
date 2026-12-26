// #4514: the second step when the security key does not work on this device, in a real browser against the real
// Worker (wrangler dev, temporary D1): the sign-in stays open with the reason, offers to try again or to approve it
// on another device (link + QR code + number), and finishes by itself after the touch there.
// There the touch comes from a YubiKey registered for opening the vault, not from the second-step key.
//
//   npm run build -w @cap/web && node apps/web/test/second-fallback.mjs [--shots DIR]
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

const persist = mkdtempSync(join(tmpdir(), "cap-second-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
const port = 24000 + Math.floor(Math.random() * 2000);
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
// "localhost", not an IP: WebAuthn needs a domain as RP ID
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}

const master = "correct horse battery staple 42";
const email = `second-${Date.now()}@example.test`;
const title = "Second Bank";
const shot = (p, name) => (shots ? p.screenshot({ path: join(shots, name), fullPage: true }) : null);

const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const plug = async () =>
    (await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
    })).authenticatorId;
  await page.goto(base + "/");
  /** navigator.credentials.create in the page for the server's options (what webauthn.ts does). */
  const create = (o) =>
    page.evaluate(async (o) => {
      const un = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const en = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const cred = await navigator.credentials.create({ publicKey: { ...o, hints: undefined, extensions: undefined, attestation: "none", challenge: un(o.challenge), user: { ...o.user, id: un(o.user.id) }, excludeCredentials: [] } });
      return {
        id: cred.id, rawId: cred.id, type: cred.type, authenticatorAttachment: "cross-platform", clientExtensionResults: {},
        response: { clientDataJSON: en(cred.response.clientDataJSON), attestationObject: en(cred.response.attestationObject), transports: ["usb", "nfc"] },
      };
    }, o);
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  await c.putItem(newId(), 0, { title, username: "alice", password: "s3cret" });
  // the second-step key, then unplugged for good; the YubiKey that opens the vault stays
  const gone = await plug();
  const so = await c.securityKeyOptions(email, master);
  await c.addSecurityKey(so.challengeId, await create(so.options), "Lost key");
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: gone });
  await plug();
  const po = await c.passkeyRegistrationOptions(email, master, "security_key");
  await c.addPasskey(po.challenge_id, await create(po.options), crypto.getRandomValues(new Uint8Array(32)));

  // WebAuthn is there but the key is not (an iPad without NFC, a phone that never shows the key's screen):
  // the sign-in stays open, says what happened, and is finished by a touch on another device
  for (const [opts, tag] of [[{ viewport: { width: 1280, height: 860 }, locale: "ja-JP" }, "pc-ja"], [{ viewport: { width: 390, height: 844 } }, "phone"]]) {
    const nctx = await browser.newContext(opts);
    const n = await nctx.newPage();
    const errors = [];
    n.on("pageerror", (e) => errors.push(String(e)));
    await n.addInitScript(() => {
      navigator.credentials.get = async () => { throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"); };
    });
    await n.goto(base + "/");
    await n.locator('input[name="email"], input[type="email"]').first().fill(email);
    await n.locator('input[type="password"]').first().fill(master);
    await n.locator('input[type="password"]').first().press("Enter");
    const step = n.getByTestId("second-step");
    await step.waitFor({ timeout: 60_000 });
    ok((await step.locator(".error:visible").count()) === 1, `${tag}: a key that did not work leaves the second step open with the reason`);
    await shot(n, `${tag}-nokey-step.png`);
    const buttons = step.locator("button:visible");
    ok((await buttons.count()) === 3, `${tag}: try again, approve elsewhere, cancel`);
    await buttons.nth(1).click();
    await n.getByTestId("approve-elsewhere").waitFor();
    ok(await n.getByTestId("approve-qr").locator("svg").isVisible(), `${tag}: the approve link is also a QR code`);
    await shot(n, `${tag}-nokey-approve.png`);
    ok(!(await n.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), `${tag}: no horizontal scroll (approve)`);
    const link = await n.getByTestId("approve-elsewhere").locator("input").first().inputValue();
    const num = (await n.getByTestId("approve-match").locator("strong").textContent()).trim();
    await page.goto("about:blank");
    await page.goto(link);
    await page.getByTestId("approve-numbers").locator(`input[value="${num}"]`).check();
    await page.getByRole("button", { name: "Touch my security key" }).click();
    await page.getByRole("heading", { name: "Sign-in approved" }).waitFor({ timeout: 30_000 });
    await n.getByTestId("account-menu").waitFor({ timeout: 30_000 });
    ok(errors.length === 0, `${tag}: signed in after the approval elsewhere, no page errors${errors.length ? ": " + errors.join(" | ") : ""}`);
    await nctx.close();
  }
  // and where the YubiKey works, it finishes the sign-in right there
  await page.goto("about:blank");
  await page.goto(base + "/");
  await page.locator('input[name="email"], input[type="email"]').first().fill(email);
  await page.locator('input[type="password"]').first().fill(master);
  await page.locator('input[type="password"]').first().press("Enter");
  ok(await page.getByTestId("account-menu").waitFor({ timeout: 30_000 }).then(() => true, () => false), "the YubiKey registered for opening the vault finishes the second step");
} finally {
  await browser.close();
  child.kill("SIGTERM");
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
