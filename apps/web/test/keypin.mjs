// #3506 (#3261): the security key's PIN, required (default) or not, in a real browser (Playwright + Chromium's
// virtual authenticator over USB with PRF) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/keypin.mjs [--shots DIR]
//
// - default "Required": the locked vault opens with the key and its PIN, as before (audit login_passkey)
// - "Stop asking for the PIN" (password + a touch with the PIN + a try without it) → this device opens with a
//   touch alone: the request asks for no user verification, the virtual key answers without it, and the server
//   writes login_passkey_nopin (the server's own tests show such an answer is 401 for an account set to Required)
// - a second browser (another device): the first time with the PIN, from the second time without it
// - a key that refuses the try: the setting stays "Required" and the page says to add the key again
// - "Ask for the PIN again": the other device's copy is refused, dropped, and that device goes back to the PIN
// PC width (1280) and phone width (390, Japanese) screenshots with --shots.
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

const persist = mkdtempSync(join(tmpdir(), "cap-keypin-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
const sql = (q) =>
  JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", q], { cwd: serverDir, env, encoding: "utf8" }))[0].results;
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
const email = `keypin-${Date.now()}@example.test`;
const title = "Key PIN Bank";
{
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  await c.putItem(newId(), 0, { title, username: "alice", password: "s3cret" });
}
const lastKind = () => sql(`SELECT kind FROM audit WHERE account_id = (SELECT id FROM account WHERE email = '${email}') AND kind LIKE 'login_passkey%' ORDER BY rowid DESC LIMIT 1`)[0]?.kind;

const browser = await chromium.launch();
/** A browser of its own (another device), with a virtual USB security key. */
async function device() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  if (process.env.KP_DEBUG) {
    page.on("response", (r) => r.url().includes("/api/") && console.log("DEBUG", r.status(), r.url().replace(base, "")));
    page.on("console", (m) => console.log("DEBUG console", m.type(), m.text().slice(0, 300)));
  }
  page.on("dialog", (d) => d.accept());
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const plug = async (uv, creds) => {
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: uv, hasPrf: true, automaticPresenceSimulation: true },
    });
    for (const credential of creds) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
    return authenticatorId;
  };
  const id = await plug(true, []);
  const credentials = async () => (await cdp.send("WebAuthn.getCredentials", { authenticatorId: id })).credentials;
  const credential = async () => (await credentials())[0];
  return { ctx, page, errors, credential };
}
async function signInWithPassword(page) {
  await page.goto(base + "/");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByTestId("items").getByText(title).waitFor({ timeout: 90_000 });
}
const passkeys = (page) => page.goto(`${base}/security/passkeys`);
const stateText = (page) => page.getByTestId("keypin-state").innerText();
async function lockAndUnlock(page) {
  await page.getByRole("button", { name: "Lock" }).click();
  await page.getByRole("button", { name: "Unlock with a passkey" }).click();
  return page.getByTestId("security-passkeys").waitFor({ timeout: 30_000 }).then(() => true, () => false);
}

try {
  // ---------- device A: the security key is added, the PIN is required by default ----------
  const A = await device();
  await signInWithPassword(A.page);
  await passkeys(A.page);
  await A.page.getByTestId("unlock-keys").getByText("No security keys yet.").waitFor({ timeout: 30_000 });
  await A.page.locator('input[name="passkey-master"]').fill(master);
  await A.page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await A.page.getByTestId("unlock-keys").getByText("Security key added").waitFor({ timeout: 30_000 });
  await A.page.getByTestId("keypin-state").getByText("Required (the default)").waitFor({ timeout: 30_000 });
  ok(true, "the security key's PIN is Required by default");
  if (shots) await A.page.getByTestId("keypin").screenshot({ path: join(shots, "pc-keypin-required.png") });
  ok(await lockAndUnlock(A.page), "Required: the locked vault opens with the key");
  ok(lastKind() === "login_passkey", `…with the PIN, as before (${lastKind()})`);

  // ---------- a key that refuses the try without the PIN (credProtect "UV required"): stays Required ----------
  await A.page.evaluate(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    window.__refuse = true;
    navigator.credentials.get = (o) =>
      window.__refuse && o?.publicKey?.userVerification === "discouraged" ? Promise.reject(new DOMException("refused", "NotAllowedError")) : get(o);
  });
  await A.page.locator('input[name="passkey-master"]').fill(master);
  await A.page.getByTestId("keypin-toggle").click();
  await A.page.getByText("Remove the key and add it again").waitFor({ timeout: 30_000 });
  ok((await stateText(A.page)).startsWith("Required"), "a key that refuses the touch without the PIN: the PIN stays Required, and the page says to add the key again");
  ok(sql(`SELECT key_pin_optional AS o FROM account WHERE email = '${email}'`)[0].o === 0, "…and the server's setting did not change");
  if (shots) await A.page.getByTestId("keypin").screenshot({ path: join(shots, "pc-keypin-reregister.png") });
  await A.page.evaluate(() => (window.__refuse = false));

  // ---------- "Stop asking for the PIN" ----------
  await A.page.locator('input[name="passkey-master"]').fill(master);
  await A.page.getByTestId("keypin-toggle").click();
  await A.page.getByTestId("keypin-state").getByText("Not required").waitFor({ timeout: 60_000 });
  await A.page.getByTestId("keypin-devices").getByText("This device").waitFor({ timeout: 30_000 });
  ok(true, "Not required: turned on with the password and two touches; this device is listed");
  if (shots) await A.page.getByTestId("keypin").screenshot({ path: join(shots, "pc-keypin-not-required.png") });
  if (shots) await A.page.screenshot({ path: join(shots, "pc-keypin-page.png"), fullPage: true });
  ok(await lockAndUnlock(A.page), "Not required: this device opens with a touch alone");
  ok(lastKind() === "login_passkey_nopin", `…and the server saw no PIN in the key's answer (${lastKind()})`);

  // ---------- device B: another browser, with a key of its own (Chromium cannot copy a key's PRF secret) ----------
  const B = await device();
  await signInWithPassword(B.page);
  await passkeys(B.page);
  await B.page.locator('input[name="passkey-master"]').fill(master);
  await B.page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await B.page.getByTestId("unlock-keys").getByText("Security key added").nth(1).waitFor({ timeout: 30_000 });
  ok(await lockAndUnlock(B.page), "another device: the first time…");
  ok(lastKind() === "login_passkey", `…it opens with the PIN (${lastKind()})`);
  ok(await lockAndUnlock(B.page), "another device: from the second time it opens…");
  ok(lastKind() === "login_passkey_nopin", `…with a touch alone (${lastKind()})`);
  await B.page.getByTestId("keypin-devices").locator("li").nth(1).waitFor({ timeout: 30_000 });
  ok((await B.page.getByTestId("keypin-devices").locator("li").count()) === 2, "both devices are listed");

  // phone width, Japanese
  if (shots) {
    await B.page.setViewportSize({ width: 390, height: 844 });
    await B.page.locator("footer.lang select").selectOption("ja");
    await B.page.getByText("セキュリティキーの PIN").waitFor({ timeout: 10_000 });
    ok(await B.page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "phone width: no horizontal scroll");
    await B.page.getByTestId("keypin").screenshot({ path: join(shots, "phone-keypin-not-required-ja.png") });
    await B.page.locator("footer.lang select").selectOption("en");
    await B.page.setViewportSize({ width: 1280, height: 900 });
  }

  // ---------- "Ask for the PIN again" on A: B's copy is refused, dropped, and B goes back to the PIN ----------
  await A.page.locator('input[name="passkey-master"]').fill(master);
  await A.page.getByTestId("keypin-toggle").click();
  await A.page.getByTestId("keypin-state").getByText("Required (the default)").waitFor({ timeout: 60_000 });
  ok(sql(`SELECT COUNT(*) AS n FROM key_pin_wrap`)[0].n === 0, "back to Required: every device's wrap is gone on the server");
  const before = sql("SELECT MAX(rowid) AS n FROM audit")[0].n;
  ok(await lockAndUnlock(B.page), "back to Required: the other device still opens…");
  const kinds = sql(`SELECT kind FROM audit WHERE rowid > ${before} AND kind LIKE 'login_passkey%' ORDER BY rowid`).map((r) => r.kind);
  ok(kinds.join(",") === "login_passkey_fail,login_passkey", `…its touch without the PIN was refused and it went on to the PIN by itself (${kinds.join(",")})`);
  const kept = await B.page.evaluate(
    () =>
      new Promise((ok) => {
        const r = indexedDB.open("cap-dk", 2);
        r.onsuccess = () => {
          const g = r.result.transaction("pins").objectStore("pins").count();
          g.onsuccess = () => ok(g.result);
        };
        r.onerror = () => ok(-1);
      }),
  );
  ok(kept === 0, `…and dropped its copy (${kept} left)`);
  ok(await lockAndUnlock(B.page), "…and the next time it asks for the PIN straight away");
  ok(lastKind() === "login_passkey", `(${lastKind()})`);

  ok(!A.errors.length && !B.errors.length, `no page errors ${[...A.errors, ...B.errors].join(" | ")}`);
} finally {
  await browser.close();
  child.kill();
  try {
    rmSync(persist, { recursive: true, force: true });
  } catch {}
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
