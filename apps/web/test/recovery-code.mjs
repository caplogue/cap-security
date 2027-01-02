// #5864: the recovery code made again while signed in, in a real browser against the real Worker (wrangler dev,
// temporary D1): Security › Recovery code shows a new code once, replaces the server's copy only after it was typed
// back (a wrong code or Cancel keeps the old one working), asks for a touch of the security key on an account that
// has one, and leaves the vault open with its items. PC and phone widths, English and Japanese.
//
//   npm run build -w @cap/web && node apps/web/test/recovery-code.mjs [--shots DIR]
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient, deriveRecoveryAuthKey, newId, toB64url } from "../../../packages/core/src/index.ts";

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

const persist = mkdtempSync(join(tmpdir(), "cap-recode-"));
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
const shot = (p, name) => (shots ? p.screenshot({ path: join(shots, name), fullPage: true }) : null);
/** What /api/recovery/start says for this code: 200 or 403 (asks for the second step) = right, 401 = not. */
const startWith = async (email, code) =>
  (await fetch(`${base}/api/recovery/start`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": `10.9.${Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}` }, body: JSON.stringify({ email, rak: toB64url(await deriveRecoveryAuthKey(code)) }) })).status;

async function signIn(p, email) {
  await p.goto(base + "/");
  await p.locator('input[name="email"], input[type="email"]').first().fill(email);
  await p.locator('input[type="password"]').first().fill(master);
  await p.locator('input[type="password"]').first().press("Enter");
  await p.getByTestId("account-menu").waitFor({ timeout: 60_000 });
}
async function openPage(p) {
  if ((p.viewportSize()?.width ?? 1280) <= 900) await p.locator("#navtg").click();
  const side = p.locator("aside.side");
  const fold = side.locator("details.fold").filter({ has: p.locator("summary .lb", { hasText: /^(Security|セキュリティ)$/ }) });
  if (!(await fold.evaluate((d) => d.open))) await fold.locator("summary").click();
  await fold.getByRole("link", { name: /^(Recovery code|回復コード)$/ }).click();
  await p.getByTestId("recovery-code-section").waitFor({ timeout: 30_000 });
}

const browser = await chromium.launch();
try {
  // ----- an account without a second step, at PC width (English) and phone width (Japanese) -----
  for (const [opts, tag] of [[{ viewport: { width: 1280, height: 860 }, locale: "en-US" }, "pc"], [{ viewport: { width: 390, height: 844 }, locale: "ja-JP", isMobile: true, hasTouch: true }, "phone-ja"]]) {
    const email = `recode-${tag}-${Date.now()}@example.test`;
    const c = new CapClient(base);
    const { recoveryCode } = await c.register(email, master);
    await c.login(email, master);
    const id = newId();
    await c.putItem(id, 0, { title: "Recode Bank", username: "alice", password: "s3cret" });
    const ctx = await browser.newContext(opts);
    const p = await ctx.newPage();
    const errors = [];
    p.on("pageerror", (e) => errors.push(String(e)));
    await signIn(p, email);
    await openPage(p);
    ok(new URL(p.url()).pathname === "/security/recovery-code", `${tag}: the page has its own URL`);
    await shot(p, `${tag}-1-start.png`);
    const sec = p.getByTestId("recovery-code-section");
    await sec.getByTestId("recovery-code-new").click();
    const code = (await sec.getByTestId("recovery-code-shown").textContent()).trim();
    ok(/^[A-Z2-7]{4}(-[A-Z2-7]{1,4})+$/.test(code), `${tag}: a new code is shown`);
    await shot(p, `${tag}-2-shown.png`);
    ok(!(await p.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), `${tag}: no horizontal scroll`);
    // a typing mistake: refused on the device, nothing sent
    const typed = sec.locator('input[name="recovery-code-typed"]');
    await typed.fill(code.slice(0, -1) + (code.endsWith("A") ? "B" : "A"));
    await sec.locator('input[name="recovery-code-master"]').fill(master);
    await sec.getByTestId("recovery-code-save").click();
    ok(await sec.locator(".error:visible").isVisible(), `${tag}: a code typed wrong is refused with the reason`);
    await shot(p, `${tag}-3-mismatch.png`);
    ok((await startWith(email, recoveryCode)) === 200, `${tag}: the old code still works after the mismatch`);
    // Cancel: the old code stays
    await sec.getByTestId("recovery-code-cancel").click();
    await sec.getByTestId("recovery-code-new").waitFor();
    ok((await startWith(email, code)) === 401 && (await startWith(email, recoveryCode)) === 200, `${tag}: after Cancel the new code does nothing and the old one works`);
    // again, typed right (lower case with spaces is the same code)
    await sec.getByTestId("recovery-code-new").click();
    const code2 = (await sec.getByTestId("recovery-code-shown").textContent()).trim();
    await typed.fill(code2.toLowerCase().replace(/-/g, " "));
    await sec.locator('input[name="recovery-code-master"]').fill(master);
    await sec.getByTestId("recovery-code-save").click();
    await sec.getByTestId("recovery-code-replaced").waitFor({ timeout: 60_000 });
    await shot(p, `${tag}-4-replaced.png`);
    ok((await startWith(email, recoveryCode)) === 401, `${tag}: the old code stops working`);
    ok((await startWith(email, code2)) === 200, `${tag}: the new code starts a recovery`);
    const other = new CapClient(base);
    await other.login(email, master);
    ok((await other.sync()).items.some((i) => i.id === id && i.body.password === "s3cret"), `${tag}: the master password still opens the same items`);
    ok(errors.length === 0, `${tag}: no page errors${errors.length ? ": " + errors.join(" | ") : ""}`);
    await ctx.close();
  }

  // ----- an account with a security key: the touch is asked for -----
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" });
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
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
  const email = `recode-key-${Date.now()}@example.test`;
  const c = new CapClient(base);
  const { recoveryCode } = await c.register(email, master);
  await c.login(email, master);
  const so = await c.securityKeyOptions(email, master);
  await c.addSecurityKey(so.challengeId, await create(so.options), "Test key");
  await signIn(page, email);
  await openPage(page);
  const sec = page.getByTestId("recovery-code-section");
  await sec.getByTestId("recovery-code-new").click();
  const code = (await sec.getByTestId("recovery-code-shown").textContent()).trim();
  await sec.locator('input[name="recovery-code-typed"]').fill(code);
  await sec.locator('input[name="recovery-code-master"]').fill(master);
  await sec.getByTestId("recovery-code-save").click();
  await sec.getByTestId("recovery-code-replaced").waitFor({ timeout: 60_000 });
  ok((await startWith(email, recoveryCode)) === 401, "key: the old code stops working after the touch");
  ok((await startWith(email, code)) === 403, "key: the new code is right (and asks for the second step)");
  ok((await c.securityKeys()).length === 1, "key: the security key stays");
  await ctx.close();
} finally {
  await browser.close();
  child.kill("SIGTERM");
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
