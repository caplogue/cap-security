// End-to-end check of the web vault in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/web/test/e2e.mjs [--shots DIR]
//
// Checks: register → recovery code → add item → sign out → sign in → item
// decrypts; edit and delete; passkey unlock with a PRF authenticator and the
// password fallback without PRF; recovery code → new password → new code; no plaintext (master password, item fields) in any
// request URL or body; the chosen 15 minutes without activity lock the vault; strict CSP
// with no violations; email aliases (create for an item, leak flag from an
// authenticated third-party sender, disable), remote MCP tokens and emergency
// access (contact code, request, approve, open, reject), shared vaults (fingerprint
// check before adding a member, shared item, the roster's ✔ / ⚠ key changed states
// when the server swaps a key, removal with key rotation).
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium, devices } = require("playwright");
const QRCode = require("qrcode");

/** keyFingerprint (v1) of packages/core: six groups of five digits of SHA-256("cap/v1/fingerprint|" ∥ key). */
function fingerprintV1(b64) {
  const d = createHash("sha256").update(Buffer.concat([Buffer.from("cap/v1/fingerprint|"), Buffer.from(b64, "base64url")])).digest();
  const g = [];
  for (let i = 0; i < 6; i++) {
    let n = 0;
    for (let j = 0; j < 5; j++) n = n * 256 + d[i * 5 + j];
    g.push(String(n % 100000).padStart(5, "0"));
  }
  return g.join(" ");
}

/** The path apps/web/src/ui/qr.ts draws for `text` (4-module quiet zone, level M). */
function qrPath(text) {
  const q = QRCode.create(text, { errorCorrectionLevel: "M" });
  let d = "";
  for (let r = 0; r < q.modules.size; r++) for (let c = 0; c < q.modules.size; c++) if (q.modules.get(r, c)) d += `M${c + 4} ${r + 4}h1v1h-1z`;
  return d;
}

/** RFC 6238 code (SHA1, 6 digits, 30 s) for a base32 secret at time t (ms), to compare with the page. */
function totpAt(secret, t) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const mac = createHmac("sha1", key).update(msg).digest();
  const o = mac[19] & 15;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}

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

const persist = mkdtempSync(join(tmpdir(), "cap-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
// reads/writes the local D1 the dev server uses (only to reset rate-limit counters between steps)
const sql = (q) =>
  JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", q], { cwd: serverDir, env, encoding: "utf8" }))[0].results;
/**
 * Opens a screen from the side menu (on a phone the menu is a drawer: open it first).
 * "Group/Page" opens the group's accordion (if closed) and follows the page's link.
 */
// sections that live in the account menu (top right), not the side menu
const ACCOUNT_MENU = new Set(["Sharing", "Your data", "Account", "Support"]);
async function go(p, name) {
  const [grp, sub] = name.split("/");
  if (ACCOUNT_MENU.has(grp)) {
    await p.getByTestId("account-menu").click();
    return p.locator("details.um .dd").getByRole("link", { name: sub, exact: true }).click();
  }
  if ((p.viewportSize()?.width ?? 1280) <= 900) await p.locator("#navtg").click();
  const side = p.locator("aside.side");
  if (!sub) return side.getByRole("link", { name: grp, exact: true }).click();
  const fold = side.locator("details.fold").filter({ has: p.locator("summary .lb", { hasText: new RegExp(`^${grp}$`) }) });
  if (!(await fold.evaluate((d) => d.open))) await fold.locator("summary").click();
  await fold.getByRole("link", { name: sub, exact: true }).click();
}

const pepper = randomBytes(32).toString("hex");
/**
 * An address whose answer from /api/prelogin, once its account is gone, is the plain one: the default KDF
 * and no device key. The server answers an unknown email with a made-up answer (src/prelogin.ts
 * fakePrelogin: HMAC(pepper, "prelogin|<email>")), and about 1 in 5 of those asks for a raised KDF (up to
 * 1 GiB, t 20: minutes in the browser) or a device key — that, not the account check, is what made the
 * "deleted account cannot sign in" step run past its wait now and then (#1562).
 */
function plainAfterDelete(prefix) {
  for (let i = 0; ; i++) {
    const mail = `${prefix}-${Date.now()}-${i}@example.test`;
    const r = createHmac("sha256", pepper).update(`prelogin|${mail}`).digest();
    if (r[16] >= 38 && r[20] >= 20) return mail; // FAKE_RAISED_PER_256 = 38 · FAKE_DK_PER_256 = 20 (SALT_BYTES 16)
  }
}

const port = 20000 + Math.floor(Math.random() * 2000);
// #1671: the upstream list of passkey sites, served locally; the Worker's daily cron fetches it (--test-scheduled)
const pkSites = (await import("node:http")).createServer((_req, res) => {
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify({
    "ed.example.net": { passwordless: "allowed", documentation: "https://ed.example.net/help/passkeys" },
    "shop.example.com": { passwordless: "allowed" },
    "wish.example": { contact: { twitter: "x" } },
  }));
});
await new Promise((r) => pkSites.listen(port + 500, "127.0.0.1", r));
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    "--var", `PEPPER:${pepper}`, "--var", "SIGNUP:open",
    "--var", "ALIAS_DOMAIN:alias.example.com",
    // wrangler.jsonc carries the hosted operator values; this test runs the open edition
    ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "RELAY_OPENS_AT", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PUBLIC_ORIGIN:http://localhost:${port}`,
    "--var", `PASSKEY_SITES_URL:http://127.0.0.1:${port + 500}/all.json`, "--test-scheduled", "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
// "localhost", not an IP: WebAuthn needs a domain as RP ID.
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}

const email = `e2e-${Date.now()}@example.test`;
let master = "correct horse battery staple 42";
const firstMaster = master;
const item = { title: "Example Bank", username: "alice.example", url: "https://bank.example.org/login", notes: "branch 012 secret note" };

const browser = await chromium.launch();
// the words below are the English ones: a machine whose own language is another one (the test machines are Japanese) opens the pages in English too
{
  const newContext = browser.newContext.bind(browser);
  browser.newContext = (o = {}) => newContext({ locale: "en-US", ...o });
}
try {
  // ---------- headers ----------
  const idx = await fetch(base + "/");
  const csp = idx.headers.get("content-security-policy") ?? "";
  ok(idx.status === 200 && csp.includes("script-src 'self' 'wasm-unsafe-eval'") && !csp.includes("unsafe-inline"), "index.html served with strict CSP (no unsafe-inline)");
  ok(idx.headers.get("strict-transport-security")?.includes("max-age") && idx.headers.get("cache-control")?.startsWith("no-store"), "index.html has HSTS and no-store");
  const html = await idx.text();
  ok(/<script[^>]+integrity="sha384-[A-Za-z0-9+/=]+"/.test(html) && /<link[^>]+integrity="sha384-/.test(html), "script and stylesheet carry SRI");
  ok((await fetch(base + "/api/nope")).status === 404, "unknown /api path is still a JSON 404");
  const ico = await fetch(base + "/favicon.ico");
  const svgIcon = await fetch(base + "/favicon.svg");
  ok(ico.status === 200 && svgIcon.status === 200 && /image\/svg/.test(svgIcon.headers.get("content-type") ?? "") && html.includes('href="/favicon.svg"'), "favicon (ico and svg) served and linked");

  // ---------- browser ----------
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  // #5169: the vault does not lock by itself unless a time is chosen; this run chooses 15 minutes
  // (the default, the passcode and the other times are in test/quicklock.mjs)
  await ctx.addInitScript(() => localStorage.setItem("cap.autoLock", "15"));
  const page = await ctx.newPage();
  await page.clock.install();
  const problems = [];
  // false while the test makes the faked HIBP answer 503 on purpose
  let hibpUp = true;
  // true while the test gives a wrong master password on purpose (the server answers 403)
  let expect403 = false;
  page.on("console", (m) => {
    // 401s are expected: the test deliberately tries the old password and a used recovery code.
    if (m.type() === "error" && /status of 404/.test(m.text())) console.log("404 AT: " + (m.location()?.url ?? "?"));
    if (m.type() === "error" && !/status of 401/.test(m.text()) && !(!hibpUp && /status of 503/.test(m.text())) && !(expect403 && /status of 40[39]/.test(m.text()))) problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  const sent = [];
  page.on("request", (r) => sent.push({ url: r.url(), method: r.method(), body: r.postData() ?? "" }));
  page.on("dialog", (d) => d.accept());

  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).click().catch(async (e) => {
    console.log(`the first page said: ${(await page.locator("body").innerText().catch(() => "")).replace(/\s+/g, " ").slice(0, 600)} [${page.url()}]`);
    throw e;
  });
  await page.getByLabel("Email").fill(email);
  // ASVS V6.2.4・V6.2.11 (#1467): a common or context-word master password is refused before anything is sent
  for (const [weak, says] of [
    ["password123456", "most common passwords"],
    ["capsecurity2026", "easy-to-guess words"],
  ]) {
    await page.getByLabel("Master password", { exact: true }).fill(weak);
    await page.getByLabel("Repeat master password").fill(weak);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByRole("alert").filter({ hasText: says }).waitFor({ timeout: 10_000 });
    ok(!sent.some((r) => r.url.includes("/api/") && r.method === "POST"), `sign-up refuses "${weak}" (${says})`);
  }
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  const code = await page.getByTestId("recovery-code").textContent({ timeout: 60_000 });
  ok(/^[A-Z2-7]{4}(-[A-Z2-7]{1,4})+$/.test(code ?? ""), "recovery code shown once after registration");
  if (shots) await page.screenshot({ path: join(shots, "pc-recovery.png") });
  ok(!(await page.getByRole("button", { name: "Continue" }).isVisible()), "recovery: Continue is hidden until the code is downloaded");
  const [dl] = await Promise.all([page.waitForEvent("download"), page.getByTestId("recovery-download").click()]);
  const saved = readFileSync(await dl.path(), "utf8");
  ok(dl.suggestedFilename().endsWith(".txt") && saved.includes(code), "recovery: the text file holds the code");
  await page.getByRole("button", { name: "Continue" }).click();

  // add an item with a generated password
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill(item.title);
  await page.getByLabel("Username").fill(item.username);
  await page.getByRole("button", { name: "Generate", exact: true }).click();
  const generated = await page.locator('input[name="item-password"]').inputValue();
  ok(generated.length === 20, "generator fills a 20-character password");
  await page.getByLabel("Website").fill(item.url);
  await page.getByLabel("Notes", { exact: true }).fill(item.notes);
  if (shots) await page.screenshot({ path: join(shots, "pc-edit.png") });
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText(item.title).waitFor();

  // a second item, then search
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("Mail account");
  await page.getByLabel("Username").fill("bob");
  await page.locator('input[name="item-password"]').fill("hunter2-but-longer");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Mail account").waitFor();
  await page.getByLabel("Search").fill("bank");
  ok((await page.getByTestId("items").locator("li").count()) === 1, "search filters on the device");
  await page.getByLabel("Search").fill("");
  if (shots) await page.screenshot({ path: join(shots, "pc-list.png") });

  // ---------- favorites (v0.31) ----------
  ok(await page.getByTestId("fav-filter").isHidden(), "the favorites filter is hidden while nothing is starred");
  const firstTitle = () => page.getByTestId("items").locator("li .title").first().textContent();
  const titleBefore = await firstTitle();
  const mailRow = page.getByTestId("items").locator("li", { hasText: "Mail account" });
  await mailRow.getByTestId("fav").click();
  await page.getByTestId("items").locator("li").first().getByText("Mail account").waitFor();
  ok(titleBefore !== "Mail account" && (await firstTitle()) === "Mail account", "a starred item moves to the top");
  ok((await mailRow.getByTestId("fav").getAttribute("aria-pressed")) === "true", "the star is pressed");
  await page.getByTestId("fav-filter").click();
  ok((await page.getByTestId("items").locator("li").count()) === 1, "the filter shows only favorites");
  if (shots) {
    await page.getByTestId("fav-filter").click();
    await page.screenshot({ path: join(shots, "pc-fav.png") });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: join(shots, "phone-fav.png") });
    await page.locator("#navtg").click();
    await page.waitForTimeout(400);
    await page.screenshot({ path: join(shots, "phone-drawer.png") });
    await page.locator(".backdrop").click({ position: { x: 370, y: 400 } });
    await page.waitForTimeout(400);
    await page.getByTestId("account-menu").click();
    await page.screenshot({ path: join(shots, "phone-account-menu.png") });
    await page.getByTestId("account-menu").click();
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("お気に入り", { exact: false }).first().waitFor();
    await page.screenshot({ path: join(shots, "phone-fav-ja.png") });
    await page.setViewportSize({ width: 1280, height: 860 });
    await page.waitForTimeout(400);
    await page.screenshot({ path: join(shots, "pc-fav-ja.png") });
    await page.getByTestId("account-menu").click();
    await page.screenshot({ path: join(shots, "pc-account-menu-ja.png") });
    await page.getByTestId("account-menu").click();
    await page.locator("#navtg").click();
    await page.waitForTimeout(400);
    await page.screenshot({ path: join(shots, "pc-mini-ja.png") });
    await page.locator("#navtg").click();
    await page.locator("footer.lang select").selectOption("en");
    await page.getByTestId("fav-filter").click();
  }
  await page.getByTestId("fav-filter").click();
  ok((await page.getByTestId("items").locator("li").count()) === 2, "the filter turns off");
  await page.getByTestId("items").getByText("Mail account").click();
  ok((await page.locator('input[name="item-password"]').inputValue()) === "hunter2-but-longer", "starring keeps the item's password");
  await page.getByRole("button", { name: "Cancel" }).click();
  await mailRow.getByTestId("fav").click();
  await page.getByTestId("fav-filter").waitFor({ state: "hidden" });
  ok((await firstTitle()) === titleBefore, "unstarring puts it back in title order");

  // ---------- folders (v0.32) ----------
  ok(await page.getByTestId("folder-filter").isHidden(), "the folder filter is hidden while no item has a folder");
  await page.getByTestId("items").getByText("Mail account").click();
  await page.getByLabel("Folder", { exact: true }).fill("  Work  ");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("folder-filter").waitFor();
  ok(await page.getByTestId("items").locator("li", { hasText: "Mail account" }).getByText("📁 Work").isVisible(), "the folder shows under the item");
  await page.getByRole("button", { name: "New item" }).click();
  ok((await page.locator("#folder-names option").evaluateAll((os) => os.map((o) => o.value))).join() === "Work", "the folder field offers the folders in use");
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByTestId("folder-filter").selectOption("Work");
  ok((await page.getByTestId("items").locator("li").count()) === 1, "picking a folder shows only its items");
  await page.getByTestId("folder-filter").selectOption({ label: "No folder" });
  ok((await page.getByTestId("items").locator("li").count()) === 1 && !(await page.getByTestId("items").getByText("Mail account").count()), "No folder shows the rest");
  await page.getByTestId("folder-filter").selectOption("");
  await page.getByLabel("Search").fill("work");
  ok((await page.getByTestId("items").locator("li").count()) === 1, "search finds the folder name");
  await page.getByLabel("Search").fill("");
  if (shots) {
    await page.screenshot({ path: join(shots, "pc-folder.png") });
    await page.getByTestId("items").getByText("Mail account").click();
    await page.screenshot({ path: join(shots, "pc-folder-edit.png") });
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: join(shots, "phone-folder.png") });
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("すべてのフォルダ").first().waitFor({ state: "attached" });
    await page.screenshot({ path: join(shots, "phone-folder-ja.png") });
    await page.setViewportSize({ width: 1280, height: 860 });
    await page.getByTestId("items").getByText("Mail account").click();
    await page.screenshot({ path: join(shots, "pc-folder-edit-ja.png") });
    await page.getByRole("button", { name: "キャンセル" }).click();
    await page.locator("footer.lang select").selectOption("en");
  }
  await page.getByTestId("items").getByText("Mail account").click();
  ok((await page.getByLabel("Folder", { exact: true }).inputValue()) === "Work", "the folder is saved trimmed");
  await page.getByLabel("Folder", { exact: true }).fill("");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("folder-filter").waitFor({ state: "hidden" });
  ok(true, "clearing the last folder hides the filter");

  // TOTP from a QR image: the code shows and matches RFC 6238; the secret never leaves the page
  const totpSecret = Array.from(randomBytes(16), (x) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[x & 31]).join("");
  const qrPng = await QRCode.toBuffer(`otpauth://totp/Example:bob?secret=${totpSecret}&issuer=Example`, { width: 300 });
  const sentBeforeTotp = sent.length;
  await page.getByTestId("items").getByText("Mail account").click();
  await page.locator('input[name="totp-qr"]').setInputFiles({ name: "qr.png", mimeType: "image/png", buffer: qrPng });
  await page.getByTestId("totp-code").waitFor({ timeout: 10_000 });
  ok((await page.locator('input[name="totp"]').inputValue()).includes(`secret=${totpSecret}`), "a QR image fills the TOTP secret");
  const shown = (await page.getByTestId("totp-code").textContent()).replace(/\s/g, "");
  const nowMs = Date.now();
  ok([nowMs - 30000, nowMs, nowMs + 30000].map((t) => totpAt(totpSecret, t)).includes(shown), "the shown code matches RFC 6238");
  ok(/^\d+ s$/.test(await page.getByTestId("totp-left").textContent()), "the seconds left are shown");
  if (shots) await page.screenshot({ path: join(shots, "pc-totp.png") });
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("2FA").waitFor();
  await page.locator('input[name="totp"]').count();
  await page.getByTestId("items").getByText("Mail account").click();
  await page.getByTestId("totp-code").waitFor({ timeout: 10_000 });
  ok(!sent.slice(sentBeforeTotp).some((r) => `${r.url} ${r.body}`.includes(totpSecret) || `${r.url} ${r.body}`.includes(shown)),
    "neither the TOTP secret nor the code is sent to the server");
  await page.getByRole("button", { name: "Cancel" }).click();

  // ---------- password history (v0.30) ----------
  const pwIn = () => page.locator('input[name="item-password"]');
  const openMail = async () => {
    await page.getByTestId("items").getByText("Mail account").click();
    await page.getByTestId("totp-code").waitFor({ timeout: 10_000 });
  };
  await openMail();
  ok((await page.getByTestId("pwhist").count()) === 0, "no history before the password changes");
  await pwIn().fill("second-password-long");
  await page.getByRole("button", { name: "Save" }).click();
  await openMail();
  await pwIn().fill("third-password-long");
  await page.getByRole("button", { name: "Save" }).click();
  await openMail();
  await page.getByTestId("pwhist").locator("summary").click();
  ok((await page.getByTestId("pwhist").locator("summary").textContent()).includes("(2)"), "two old passwords are kept");
  ok((await page.getByTestId("pwhist").textContent()).includes("••••••••") && !(await page.getByTestId("pwhist").textContent()).includes("hunter2"), "old passwords are hidden until shown");
  await page.getByTestId("pwhist").getByRole("button", { name: "Show" }).last().click();
  ok((await page.getByTestId("pwhist").textContent()).includes("hunter2-but-longer"), "Show reveals the oldest password");
  if (shots) {
    await page.screenshot({ path: join(shots, "pc-pwhist.png") });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByTestId("pwhist").scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "phone-pwhist.png") });
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("パスワードの履歴", { exact: false }).first().waitFor();
    await page.getByTestId("pwhist").scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "phone-pwhist-ja.png") });
    await page.setViewportSize({ width: 1280, height: 860 });
    await page.screenshot({ path: join(shots, "pc-pwhist-ja.png") });
    await page.locator("footer.lang select").selectOption("en");
    await page.getByTestId("items").getByText("Mail account").waitFor().catch(() => {});
    await openMail().catch(() => {});
    if (!(await page.getByTestId("pwhist").locator("ul").isVisible())) await page.getByTestId("pwhist").locator("summary").click();
  }
  await page.getByTestId("pwhist-use").last().click();
  ok((await pwIn().inputValue()) === "hunter2-but-longer", "Use puts an old password back in the field");
  await page.getByRole("button", { name: "Save" }).click();
  await openMail();
  await page.getByTestId("pwhist").locator("summary").click();
  const histText = await page.getByTestId("pwhist").locator("summary").textContent();
  ok(histText.includes("(2)"), "reusing an old password moves the current one into the history without duplicates");
  await page.getByTestId("pwhist-clear").click();
  await page.getByRole("button", { name: "Save" }).click();
  await openMail();
  ok((await page.getByTestId("pwhist").count()) === 0, "Clear history removes it on save");
  ok(!sent.some((r) => `${r.url} ${r.body}`.includes("second-password-long")), "old passwords are never sent in the clear");
  await page.getByRole("button", { name: "Cancel" }).click();

  // sign out, sign in again → decrypts
  // ASVS V14.3.1 (#1494): a new-item draft left in sessionStorage is gone after signing out
  await page.evaluate(() => sessionStorage.setItem("cap.itemDraft", JSON.stringify({ title: "draft-left", url: "https://draft.example" })));
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").waitFor();
  ok((await page.evaluate(() => sessionStorage.getItem("cap.itemDraft"))) === null, "signing out removes the item draft from sessionStorage");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).click({ timeout: 60_000 });
  ok((await page.locator('input[name="item-password"]').inputValue()) === generated, "after signing in again the item decrypts with the same password");
  ok((await page.getByLabel("Notes", { exact: true }).inputValue()) === item.notes, "notes decrypt");

  // edit → save → delete the other one
  await page.getByLabel("Username").fill("alice.renamed");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("alice.renamed").waitFor();

  // ---------- earlier versions (監査 T-09) ----------
  await page.getByTestId("items").getByText(item.title).click();
  await page.getByTestId("versions").locator("summary").click();
  await page.getByTestId("version-row").first().waitFor({ timeout: 30_000 });
  const versionText = await page.getByTestId("versions-list").innerText();
  ok(versionText.includes(item.username) && !versionText.includes("alice.renamed"), "Previous versions lists the version before the rename, not the current one");
  await page.getByTestId("version-row").filter({ hasText: item.username }).first().getByTestId("version-restore").click();
  await page.getByTestId("items").getByText(item.username).waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("items").getByText("alice.renamed").count()) === 0, "Restore this version makes it the current one");
  await page.getByTestId("items").getByText(item.title).click();
  await page.getByTestId("versions").locator("summary").click();
  await page.getByTestId("versions-list").getByText(/alice\.renamed/).waitFor({ timeout: 30_000 });
  ok(true, "the replaced version is kept in the history");
  if (shots) {
    await page.getByTestId("versions").scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "pc-versions.png") });
    const vp = page.viewportSize();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByTestId("versions").scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "phone-versions.png") });
    if (vp) await page.setViewportSize(vp);
  }
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByTestId("items").getByText("Mail account").click();
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByText("1 of 1 items").waitFor();
  ok(true, "edit and delete work");

  // ---------- trash (v0.29) ----------
  await page.getByTestId("trash-open").click();
  await page.getByTestId("trash").getByText("Mail account").waitFor();
  ok((await page.getByTestId("trash").getByText(/removed for good on/).count()) === 1, "the trash shows when the item goes for good");
  if (shots) {
    await page.screenshot({ path: join(shots, "pc-trash.png") });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: join(shots, "phone-trash.png") });
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("ゴミ箱", { exact: true }).first().waitFor();
    await page.screenshot({ path: join(shots, "phone-trash-ja.png") });
    await page.setViewportSize({ width: 1280, height: 860 });
    await page.screenshot({ path: join(shots, "pc-trash-ja.png") });
    await page.locator("footer.lang select").selectOption("en");
    await page.getByText("Trash", { exact: true }).first().waitFor();
  }
  await page.getByTestId("trash-restore").click();
  await page.getByText("The trash is empty.").waitFor();
  await page.getByRole("button", { name: "Back" }).click();
  await page.getByText("2 of 2 items").waitFor();
  ok((await page.getByTestId("trash-open").count()) === 0, "restore brings the item back and empties the trash");
  await page.getByTestId("items").getByText("Mail account").click();
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByText("1 of 1 items").waitFor();
  await page.getByTestId("trash-open").click();
  await page.getByTestId("trash-delete").click();
  await page.getByText("The trash is empty.").waitFor();
  await page.getByRole("button", { name: "Back" }).click();
  await page.getByText("1 of 1 items").waitFor();
  ok((await page.getByTestId("trash-open").count()) === 0, "delete for good empties the trash");

  // ---------- auto-lock ----------
  await page.clock.fastForward("14:50");
  ok((await page.getByTestId("locked").count()) === 0, "still unlocked after 14 min 50 s");
  await page.clock.fastForward("00:20");
  await page.getByTestId("locked").waitFor({ timeout: 5000 }).catch(() => {});
  ok((await page.getByTestId("locked").count()) === 1, "locked after 15 min without activity");
  ok((await page.getByText(item.title).count()) === 0, "locked screen shows no item data");
  if (shots) await page.screenshot({ path: join(shots, "pc-locked.png") });
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
  ok(true, "unlock with the master password restores the list");

  // ---------- passkeys (virtual authenticators) ----------
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const authOpts = (hasPrf) => ({
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf, automaticPresenceSimulation: true },
  });
  const { authenticatorId: prfAuth } = await cdp.send("WebAuthn.addVirtualAuthenticator", authOpts(true));
  await go(page, "Security/Passkeys");
  // adding a passkey asks for the master password again (audit T-04)
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByText("Enter your master password to add a passkey.").waitFor({ timeout: 10_000 });
  ok((await page.getByTestId("passkeys").getByText("Passkey added").count()) === 0, "adding a passkey without the master password is refused");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByTestId("passkeys").getByText("Passkey added").waitFor({ timeout: 30_000 });
  ok(true, "passkey with PRF added");
  if (shots) await page.screenshot({ path: join(shots, "pc-passkeys.png") });

  await page.getByRole("button", { name: "Lock" }).click();
  await page.getByRole("button", { name: "Unlock with a passkey" }).click();
  await page.getByTestId("security-passkeys").waitFor({ timeout: 30_000 });
  ok(new URL(page.url()).pathname === "/security/passkeys", "locked vault unlocks with the passkey and reopens the same page");
  await go(page, "Items");
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 30_000 });

  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await page.getByTestId("items").getByText(item.title).click({ timeout: 30_000 });
  ok((await page.locator('input[name="item-password"]').inputValue()) === generated, "passkey sign-in decrypts the items");
  await page.getByRole("button", { name: "Cancel" }).click();

  // An authenticator without PRF: adding is refused with a message.
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId: prfAuth });
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: prfAuth });
  const { authenticatorId: plainAuth } = await cdp.send("WebAuthn.addVirtualAuthenticator", authOpts(false));
  await go(page, "Security/Passkeys");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByText("does not support the PRF extension").waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("passkeys").getByText("Passkey added").count()) === 1, "a passkey without PRF is not added (message shown)");
  if (shots) await page.screenshot({ path: join(shots, "pc-passkeys-noprf.png") });

  // The registered credential on an authenticator that does not give PRF output:
  // sign-in works, the vault stays locked and asks for the master password.
  for (const cr of credentials) {
    // non-resident: the failed add above already left a resident key for this user on this authenticator
    const { credentialId, rpId, privateKey, signCount } = cr;
    await cdp.send("WebAuthn.addCredential", { authenticatorId: plainAuth, credential: { credentialId, isResidentCredential: false, rpId, privateKey, signCount } });
  }
  await page.getByRole("button", { name: "Lock" }).click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await page.getByText("cannot unlock the vault on this device").waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("locked").count()) === 1 && (await page.getByText(item.title).count()) === 0, "without PRF the passkey signs in but the vault stays locked");
  if (shots) await page.screenshot({ path: join(shots, "pc-noprf-fallback.png") });
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });

  // removing a passkey asks for the master password again: a wrong one is refused, the right one removes it
  await go(page, "Security/Passkeys");
  await page.getByTestId("passkeys").getByText("Passkey added").waitFor({ timeout: 30_000 });
  await page.locator('input[name="passkey-master"]').fill("not the master password at all");
  expect403 = true; // the refused removal answers 403 on purpose
  await page.getByTestId("passkeys").getByRole("button", { name: "Remove" }).click();
  await page.getByText("Wrong master password.").waitFor({ timeout: 60_000 });
  expect403 = false;
  ok((await page.getByTestId("passkeys").getByText("Passkey added").count()) === 1, "removing a passkey with a wrong master password is refused");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByTestId("passkeys").getByRole("button", { name: "Remove" }).click();
  await page.getByTestId("passkeys").getByText("No passkeys yet.").waitFor({ timeout: 60_000 });
  ok(true, "removing a passkey with the master password works");
  ok(true, "…and the master password unlocks it (fallback)");

  // ---------- #1655: a security key (YubiKey over USB) that unlocks the vault ----------
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: plainAuth });
  const usbKey = (hasPrf) => ({
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf, automaticPresenceSimulation: true },
  });
  const { authenticatorId: ykAuth } = await cdp.send("WebAuthn.addVirtualAuthenticator", usbKey(true));
  await go(page, "Security/Passkeys");
  await page.getByTestId("unlock-keys").getByText("No security keys yet.").waitFor({ timeout: 30_000 });
  // #1658: a browser cannot see the key being pulled out, so the switch is the desktop app's alone
  ok((await page.getByTestId("key-pull").count()) === 0, "the pull-out lock switch is not shown in a browser");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await page.getByTestId("unlock-keys").getByText("Security key added").waitFor({ timeout: 30_000 });
  ok(true, "a USB security key with PRF is added from its own button");
  ok(
    (await page.getByTestId("passkeys").getByText("No passkeys yet.").count()) === 1 && (await page.getByTestId("passkeys").getByText("Security key added").count()) === 0,
    "the security key is listed apart from this device's passkeys",
  );
  if (shots) await page.screenshot({ path: join(shots, "pc-security-key.png"), fullPage: true });
  await page.getByRole("button", { name: "Lock" }).click();
  await page.getByRole("button", { name: "Unlock with a passkey" }).click();
  await page.getByTestId("security-passkeys").waitFor({ timeout: 30_000 });
  // the page is drawn before its list is loaded: wait for the key's row rather than counting at once
  const keyBack = await page.getByTestId("unlock-keys").getByText("Security key added").waitFor({ timeout: 30_000 }).then(() => true, () => false);
  if (!keyBack) console.log(`DEBUG security key unlock: url=${page.url()} app=${JSON.stringify((await page.locator("#app").innerText().catch(() => "")).slice(0, 800))}`);
  ok(keyBack, "the locked vault opens with the USB security key");

  // a key that gives no PRF output (no hmac-secret, no PIN) is not added, and the screen says why
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: ykAuth });
  const { authenticatorId: ykPlain } = await cdp.send("WebAuthn.addVirtualAuthenticator", usbKey(false));
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await page.getByText("This key cannot unlock the vault, so it was not added.").waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("unlock-keys").getByText("Security key added").count()) === 1, "a security key without PRF is not added (reason shown)");
  if (shots) await page.screenshot({ path: join(shots, "pc-security-key-noprf.png"), fullPage: true });
  {
    const vp = page.viewportSize();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await page.getByTestId("unlock-keys").getByText("Security key added").waitFor({ timeout: 30_000 });
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "the passkeys page with a security key: no horizontal scroll at phone width");
    if (shots) await page.screenshot({ path: join(shots, "phone-security-key.png"), fullPage: true });
    if (vp) await page.setViewportSize(vp);
  }
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: ykPlain });
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByTestId("unlock-keys").getByRole("button", { name: "Remove" }).click();
  await page.getByTestId("unlock-keys").getByText("No security keys yet.").waitFor({ timeout: 60_000 });
  ok(true, "the security key is removed with the master password");

  // ---------- #1657: key-only mode (two USB keys, the recovery code, then only a key opens the vault) ----------
  const { authenticatorId: koA } = await cdp.send("WebAuthn.addVirtualAuthenticator", usbKey(true));
  await go(page, "Security/Passkeys");
  await page.getByTestId("key-only").waitFor({ timeout: 30_000 });
  ok(await page.getByTestId("ko-on").isDisabled(), "key-only: Turn on cannot be pressed before the three steps");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await page.locator('[data-testid="ko-step-1"].done').waitFor({ timeout: 30_000 });
  ok(await page.getByTestId("ko-on").isDisabled(), "key-only: one key is not enough");
  // the spare key is another device: the first one is unplugged while it is added
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: koA });
  const { authenticatorId: koB } = await cdp.send("WebAuthn.addVirtualAuthenticator", usbKey(true));
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await page.locator('[data-testid="ko-step-2"].done').waitFor({ timeout: 30_000 });
  ok(await page.getByTestId("ko-on").isDisabled(), "key-only: two keys without the recovery code are not enough");
  await page.locator('input[name="ko-recovery"]').fill(code.trim());
  await page.locator('[data-testid="ko-step-3"].done').waitFor({ timeout: 10_000 });
  ok(await page.getByTestId("ko-on").isEnabled(), "key-only: after the three steps Turn on can be pressed");
  if (shots) await page.screenshot({ path: join(shots, "pc-key-only-steps.png"), fullPage: true });
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByTestId("ko-on").click();
  await page.getByTestId("ko-state").getByText("On.").waitFor({ timeout: 60_000 });
  ok(true, "key-only mode turned on");
  if (shots) {
    await page.screenshot({ path: join(shots, "pc-key-only-on.png"), fullPage: true });
    const vp = page.viewportSize();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await page.getByTestId("ko-state").getByText("On.").waitFor({ timeout: 30_000 });
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "key-only: no horizontal scroll at phone width");
    await page.screenshot({ path: join(shots, "phone-key-only-on.png"), fullPage: true });
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("セキュリティキーでしか開けないようにする").waitFor();
    await page.screenshot({ path: join(shots, "phone-key-only-on-ja.png"), fullPage: true });
    if (vp) await page.setViewportSize(vp);
    await page.waitForTimeout(400);
    await page.screenshot({ path: join(shots, "pc-key-only-on-ja.png"), fullPage: true });
    await page.locator("footer.lang select").selectOption("en");
  }
  // removing a key that would leave fewer than two: the reason is shown, the key stays
  await page.locator('input[name="passkey-master"]').fill(master);
  expect403 = true; // the refused removal answers 409 on purpose
  await page.getByTestId("unlock-keys").getByRole("button", { name: "Remove" }).first().click();
  await page.getByText("Key-only mode needs two security keys.").waitFor({ timeout: 60_000 });
  expect403 = false;
  ok((await page.getByTestId("unlock-keys").getByText("Security key added").count()) === 2, "key-only: the last-but-one key cannot be removed (reason shown)");
  // the lock screen has no password field: the key opens it
  await page.getByRole("button", { name: "Lock" }).click();
  await page.getByTestId("locked-key-only").waitFor({ timeout: 10_000 });
  ok((await page.locator('input[type="password"]').count()) === 0, "key-only: the lock screen has no password field");
  if (shots) await page.screenshot({ path: join(shots, "pc-key-only-locked.png") });
  await page.getByRole("button", { name: "Open with a security key" }).click();
  await page.getByTestId("security-passkeys").waitFor({ timeout: 30_000 });
  ok(true, "key-only: the security key opens the locked vault");
  // sign-in: the right password is refused with the reason, the password field goes, the key's button opens it
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(master);
  expect403 = true; // the refusal answers 403 on purpose
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByText("This account opens only with a security key.").waitFor({ timeout: 60_000 });
  expect403 = false;
  ok(!(await page.getByLabel("Master password").isVisible()), "key-only: sign-in hides the password field after the refusal");
  ok(await page.getByTestId("signin-forgot").getByText("Lost every key? Use the recovery code").isVisible(), "key-only: the recovery code link is shown small below");
  if (shots) await page.screenshot({ path: join(shots, "pc-key-only-signin.png") });
  await page.getByRole("button", { name: "Open with a security key" }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 30_000 });
  ok(true, "key-only: sign-in with the security key opens the vault");
  // turned off with the master password: the password opens the vault again
  await go(page, "Security/Passkeys");
  await page.getByTestId("ko-state").getByText("On.").waitFor({ timeout: 30_000 });
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByTestId("ko-off").click();
  await page.getByTestId("ko-state").getByText("Off.").waitFor({ timeout: 60_000 });
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
  ok(true, "key-only: after turning it off the master password opens the vault");
  // leave no keys behind for the steps that follow
  await go(page, "Security/Passkeys");
  for (let i = 0; i < 2; i++) {
    await page.getByTestId("unlock-keys").getByText("Security key added").first().waitFor({ timeout: 30_000 });
    await page.locator('input[name="passkey-master"]').fill(master);
    await page.getByTestId("unlock-keys").getByRole("button", { name: "Remove" }).first().click();
    await page.waitForFunction((n) => document.querySelectorAll('[data-testid="unlock-keys"] li button').length === n, 1 - i, { timeout: 60_000 });
  }
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: koB });

  // ---------- recovery code ----------
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByRole("button", { name: "Forgot your master password?" }).click();
  const newMaster = "brand new master password 77";
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Recovery code").fill(code);
  await page.getByLabel("New master password", { exact: true }).fill(newMaster);
  await page.getByLabel("Repeat new master password").fill(newMaster);
  if (shots) await page.screenshot({ path: join(shots, "pc-recover.png") });
  await page.getByRole("button", { name: "Set new master password" }).click();
  const code2 = await page.getByTestId("recovery-code").textContent({ timeout: 60_000 });
  ok(!!code2 && code2 !== code, "recovery shows a NEW recovery code");
  master = newMaster;
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByTestId("items").getByText(item.title).click();
  ok((await page.locator('input[name="item-password"]').inputValue()) === generated, "after recovery the items still decrypt");
  await page.getByRole("button", { name: "Cancel" }).click();

  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(firstMaster);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByText("Wrong email or master password.").waitFor({ timeout: 60_000 });
  ok(true, "the old master password no longer works");
  await page.getByRole("button", { name: "Forgot your master password?" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Recovery code").fill(code);
  await page.getByLabel("New master password", { exact: true }).fill("yet another password 99");
  await page.getByLabel("Repeat new master password").fill("yet another password 99");
  await page.getByRole("button", { name: "Set new master password" }).click();
  await page.getByText("do not match").waitFor({ timeout: 30_000 });
  ok(true, "the used recovery code no longer works");
  await page.getByRole("button", { name: "Back to sign in" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
  ok(true, "the new master password works");

  // ---------- signed-in devices ----------
  const signInOther = async () => {
    const other = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const p = await other.newPage();
    await p.goto(base + "/");
    await p.getByLabel("Email").fill(email);
    await p.getByLabel("Master password").fill(master);
    await p.getByRole("button", { name: "Sign in", exact: true }).click();
    await p.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
    return { other, p };
  };
  const b1 = await signInOther();
  await go(page, "Security/Signed-in devices");
  const rows = page.getByTestId("sessions").locator("li");
  await rows.nth(1).waitFor({ timeout: 30_000 });
  ok((await rows.count()) === 2 && (await page.getByTestId("sessions").getByText("This device").count()) === 1, "devices list shows both sessions, one marked as this device");
  ok(/Chrome on (Linux|Windows|macOS)/.test(await rows.first().textContent()) && /last used/.test(await rows.first().textContent()), "device rows show browser/OS and last use");
  if (shots) await page.screenshot({ path: join(shots, "pc-security.png"), fullPage: true });
  // ASVS V7.5.2: the master password is asked first (a wrong one is refused, the device stays)
  const devMaster = page.getByLabel("Master password (asked to sign a device out)");
  await devMaster.fill("not the master password at all");
  expect403 = true;
  await page.getByTestId("sessions").getByRole("button", { name: "Sign out" }).click();
  await page.getByText("Wrong master password.").waitFor({ timeout: 30_000 });
  expect403 = false;
  ok((await page.getByTestId("sessions").locator("li").count()) === 2, "signing a device out with a wrong master password is refused");
  await devMaster.fill(master);
  await page.getByTestId("sessions").getByRole("button", { name: "Sign out" }).click();
  await page.getByTestId("sessions").locator("li").nth(1).waitFor({ state: "detached", timeout: 30_000 });
  await go(b1.p, "Security/Passkeys");
  await b1.p.getByText("Your session ended. Sign in again.").waitFor({ timeout: 30_000 });
  ok(true, "signing out one device sends it back to sign-in on its next action");
  await b1.other.close();

  const b2 = await signInOther();
  const b3 = await signInOther();
  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Security/Signed-in devices");
  await page.getByTestId("sessions").locator("li").nth(2).waitFor({ timeout: 30_000 });
  await page.getByLabel("Master password (asked to sign a device out)").fill(master);
  await page.getByRole("button", { name: "Sign out all other devices" }).click();
  await page.getByTestId("sessions").locator("li").nth(1).waitFor({ state: "detached", timeout: 30_000 });
  let both = 0;
  for (const b of [b2, b3]) {
    await go(b.p, "Security/Passkeys");
    if (await b.p.getByText("Your session ended. Sign in again.").waitFor({ timeout: 30_000 }).then(() => true, () => false)) both++;
    await b.other.close();
  }
  ok(both === 2 && (await page.getByTestId("sessions").locator("li").count()) === 1, "sign out all other devices ends both, keeps this one");
  await page.getByRole("button", { name: "Back" }).click();

  await go(page, "Security/Signed-in devices");
  await page.getByTestId("sessions").locator("li").first().waitFor();
  ok((await page.locator('a[href="/account/plan"]').count()) === 0, "self-hosted: no plan page");
  // the side menu keeps only what protects the vault; sharing, data, the account and support are in the account menu
  for (const gone of ["Sharing", "Support", "Plan", "Export", "Import", "Delete account"])
    ok((await page.locator("aside.side").getByText(gone, { exact: true }).count()) === 0, `side menu: no ${gone}`);
  // one URL per screen: a reload opens the same page, Back returns to the one before
  ok(new URL(page.url()).pathname === "/security/devices", "the devices page has its own URL");
  await page.reload();
  // within the auto-lock window a reload keeps the vault open (quick.ts, #5169) and opens the same page
  await page.getByTestId("sessions").locator("li").first().waitFor({ timeout: 60_000 });
  ok((await page.getByLabel("Master password", { exact: true }).count()) === 0, "a reload within the auto-lock window keeps the vault open");
  ok(new URL(page.url()).pathname === "/security/devices", "a reload keeps the page");
  // a vault that was kept open over the reload holds no key made from the master password (keeper.ts keeps the
  // vault key alone). #5431: the device key and the master password pages ask for it on the page itself (one
  // field) and go on there; before, they told the person to lock the vault and open it again
  await go(page, "Security/Device key");
  const dkAgain = page.getByTestId("dk-password-again");
  ok(await dkAgain.waitFor({ timeout: 30_000 }).then(() => true, () => false), "after the reload the device key page asks for the master password on the page");
  ok((await page.getByText("Lock the vault and unlock it with your master password to see or change the device key.").count()) === 0, "the device key page no longer says to lock the vault first");
  await dkAgain.getByLabel("Master password", { exact: true }).fill(master + " wrong");
  await dkAgain.getByRole("button", { name: "Continue", exact: true }).click();
  await dkAgain.getByRole("alert").filter({ hasText: "Wrong master password." }).waitFor({ timeout: 60_000 });
  ok((await page.getByTestId("locked").count()) === 0, "a wrong master password on the device key page leaves the vault open");
  await dkAgain.getByLabel("Master password", { exact: true }).fill(master);
  await dkAgain.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByTestId("device-key-section").getByRole("button", { name: "Turn on the device key" }).waitFor({ timeout: 60_000 });
  ok((await page.locator('input[name="dk-master"]').inputValue()) === master && (await dkAgain.count()) === 0, "the right master password shows the device key form on the same page, the password already in it");
  ok(new URL(page.url()).pathname === "/security/device-key" && (await page.getByTestId("locked").count()) === 0, "the vault was not locked on the way");
  // the same on the master password page, after another reload
  await go(page, "Security/Master password");
  await page.getByTestId("master-password-section").waitFor({ timeout: 30_000 });
  await page.reload();
  const mpAgain = page.getByTestId("mp-password-again");
  ok(await mpAgain.waitFor({ timeout: 60_000 }).then(() => true, () => false), "after a reload the master password page asks for the master password on the page");
  await mpAgain.getByLabel("Master password", { exact: true }).fill(master);
  await mpAgain.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByTestId("master-password-section").getByRole("button", { name: "Change master password" }).waitFor({ timeout: 60_000 });
  ok((await page.locator('input[name="current-master"]').inputValue()) === master && (await page.getByTestId("locked").count()) === 0, "the right master password shows the change form on the same page");
  await go(page, "Security/Signed-in devices");
  await page.getByTestId("sessions").locator("li").first().waitFor({ timeout: 30_000 });
  await go(page, "Security/Device key");

  // ---------- device key ----------
  await page.getByTestId("device-key-section").waitFor();
  ok(new URL(page.url()).pathname === "/security/device-key", "the device key page has its own URL");
  await page.goBack();
  await page.getByTestId("sessions").locator("li").first().waitFor({ timeout: 30_000 });
  ok(new URL(page.url()).pathname === "/security/devices", "the browser's Back returns to the page before");
  await page.goForward();
  const dks = page.getByTestId("device-key-section");
  await dks.getByLabel("Master password").fill(master);
  await dks.getByRole("button", { name: "Turn on the device key" }).click();
  const dk = (await dks.getByTestId("device-key").textContent({ timeout: 60_000 })).trim();
  ok(/^CAPK(-[A-Z2-7]{1,5}){6}$/.test(dk) && /^On/.test(await dks.getByTestId("device-key-state").textContent()), "device key turned on and shown once");
  if (shots) await page.screenshot({ path: join(shots, "pc-device-key.png"), fullPage: true });
  {
    const other = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const p = await other.newPage();
    await p.goto(base + "/");
    await p.getByLabel("Email").fill(email);
    await p.getByLabel("Master password").fill(master);
    await p.getByRole("button", { name: "Sign in", exact: true }).click();
    await p.getByText("This account uses a device key.", { exact: false }).waitFor({ timeout: 60_000 });
    await p.getByLabel("Device key").fill(dk.toLowerCase());
    await p.getByRole("button", { name: "Sign in", exact: true }).click();
    await p.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
    ok(true, "a new device asks for the device key, then signs in with it");
    // 監査 T-24: the device key is sealed in IndexedDB (non-extractable key), never plain in localStorage
    const plainDk = (q) => q.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith("cap.dk:")).map((k) => localStorage.getItem(k)));
    const sealedDk = (q) => q.evaluate(() => new Promise((ok) => {
      const r = indexedDB.open("cap-dk");
      r.onsuccess = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains("keys")) return ok({ n: 0, plain: false, wrapExtractable: null });
        const t = d.transaction(["keys", "wrap"], "readonly");
        const all = t.objectStore("keys").getAll(), w = t.objectStore("wrap").get("k1");
        t.oncomplete = () => ok({ n: all.result.length, plain: all.result.some((v) => typeof v === "string" || /CAPK/i.test(JSON.stringify(v))), wrapExtractable: w.result ? w.result.extractable : null });
      };
      r.onerror = () => ok({ n: -1 });
    }));
    ok((await plainDk(p)).length === 0, "the device key is not kept in localStorage");
    const sd = await sealedDk(p);
    ok(sd.n === 1 && !sd.plain && sd.wrapExtractable === false, "the device key is sealed in IndexedDB under a non-extractable key");
    // a new tab of the same browser (no kept session) signs in without typing the device key again
    const p2 = await other.newPage();
    await p2.goto(base + "/");
    // #5169: the vault stays open across the tabs of one browser, so the new tab opens as it is.
    // Sign out there to get the sign-in form, which is what this step is about.
    await p2.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
    ok(true, "a new tab of the same browser opens the vault as it is");
    await p2.getByTestId("account-menu").click();
    await p2.getByRole("button", { name: "Sign out", exact: true }).click();
    await p2.getByLabel("Email").fill(email);
    await p2.getByLabel("Master password").fill(master);
    await p2.getByRole("button", { name: "Sign in", exact: true }).click();
    await p2.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
    ok((await p2.getByLabel("Device key").count()) === 0, "after a reload the sealed device key signs in without typing it again");
    await other.close();
    // a plain value from before (localStorage) is moved into IndexedDB on the first read and removed
    const old = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const q = await old.newPage();
    await q.goto(base + "/");
    await q.evaluate(([e, k]) => localStorage.setItem("cap.dk:" + e.trim().toLowerCase(), k), [email, dk]);
    await q.reload();
    await q.getByLabel("Email").fill(email);
    await q.getByLabel("Master password").fill(master);
    await q.getByRole("button", { name: "Sign in", exact: true }).click();
    await q.getByTestId("items").getByText(item.title).waitFor({ timeout: 60_000 });
    ok((await plainDk(q)).length === 0 && (await sealedDk(q)).n === 1, "an old localStorage device key moves into IndexedDB and leaves localStorage");
    await old.close();
  }
  await dks.getByLabel("Master password").fill(master);
  await dks.getByRole("button", { name: "Turn off the device key" }).click();
  await dks.getByTestId("device-key-state").getByText("Off.").waitFor({ timeout: 60_000 });
  ok(true, "device key turned off");
  await page.getByRole("button", { name: "Back" }).click();

  // ---------- email aliases and leak flags ----------
  // An alias is made when signing up to a site: in the item editor, next to the username.
  // Until the alias settings are done, the button opens a dialog that leads to them.
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("Bank sign-up");
  await page.getByLabel("Website").fill("bank.example.org");
  await page.getByRole("button", { name: "Generate email" }).click();
  const setup = page.getByTestId("alias-setup");
  await setup.waitFor({ timeout: 30_000 });
  ok(true, "not set up yet: the button opens the setup dialog");
  if (shots) await page.screenshot({ path: join(shots, "pc-alias-setup.png") });
  await setup.getByRole("button", { name: "Open settings" }).click();
  await page.getByLabel("Your email address").waitFor();
  ok(new URL(page.url()).pathname === "/aliases/settings" && new URL(page.url()).searchParams.get("next")?.startsWith("/items/new"), "the dialog opens the alias settings, keeping the way back");
  ok((await page.getByTestId("own-domains").count()) === 0, "self-hosted: aliases use the server's domain, no own-domain choice");
  await page.getByLabel("Your email address").fill("me@example.com");
  await page.getByTestId("alias-settings-save").click();
  await page.getByRole("button", { name: "Generate email" }).waitFor({ timeout: 30_000 });
  ok((await page.getByLabel("Title").inputValue()) === "Bank sign-up" && /bank\.example\.org/.test(await page.getByLabel("Website").inputValue()), "back in the editor with what was typed");
  await page.getByRole("button", { name: "Generate email" }).click();
  await page.waitForFunction(() => /@/.test(document.querySelector('input[name="username"]')?.value ?? ""), null, { timeout: 30_000 }).catch(async (e) => {
    console.log("SCREEN (alias not filled): " + (await page.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 900));
    throw e;
  });
  const aliasAddr = await page.locator('input[name="username"]').inputValue();
  ok(/^[a-z]{2,10}\.[a-z]{2,10}\.[a-z0-9]{4}@alias\.example\.com$/.test(aliasAddr), `the alias fills the username (${aliasAddr})`);
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Bank sign-up").waitFor();
  await go(page, "Aliases/Your aliases");
  await page.getByTestId("aliases").getByText("For Bank sign-up").waitFor({ timeout: 30_000 });
  ok(true, "the alias is listed for the saved login");
  const mail = async (from, auth) =>
    fetch(`${base}/cdn-cgi/handler/email?from=${encodeURIComponent(/<(.+)>/.exec(from)[1])}&to=${encodeURIComponent(aliasAddr)}`, {
      method: "POST",
      body: [`From: ${from}`, `To: ${aliasAddr}`, `Authentication-Results: ${auth}`, "Subject: hi", `Message-ID: <${Math.random().toString(36).slice(2)}@example.net>`,
        "Date: Mon, 1 Dec 2025 00:00:00 +0000", "", "hi", ""].join("\r\n"),
    });
  await mail("Bank <news@mail.bank.example.org>", "mx.cloudflare.net; dkim=pass header.d=example.org; dmarc=pass header.from=mail.bank.example.org");
  await mail("Deals <promo@broker.example.net>", "mx.cloudflare.net; dkim=pass header.d=broker.example.net; dmarc=pass header.from=broker.example.net");
  await mail("Spoof <x@spoof.example.net>", "mx.cloudflare.net; dkim=none; spf=none; dmarc=none");
  await go(page, "Aliases/Settings");
  await go(page, "Aliases/Your aliases");
  const row2 = page.getByTestId("aliases").locator("li").first();
  await row2.getByText("3 messages").waitFor({ timeout: 30_000 });
  ok((await row2.locator(".tag.leak", { hasText: "broker.example.net" }).count()) === 1, "authenticated third-party sender is flagged as a leak");
  ok((await row2.getByText(/spoof\.example\.net/).count()) === 1 && (await row2.locator(".tag", { hasText: "spoof" }).count()) === 0, "unauthenticated sender is listed but not flagged");
  if (shots) await page.screenshot({ path: join(shots, "pc-aliases.png"), fullPage: true });
  await row2.getByRole("button", { name: "Disable" }).click();
  await page.getByTestId("aliases").getByText("Disabled").waitFor({ timeout: 30_000 });
  ok(true, "alias disabled");
  await page.getByRole("button", { name: "Back" }).click();

  // ---------- remote MCP token ----------
  await go(page, "Security/AI agent access");
  await page.locator('input[name="mcp-token-name"]').fill("e2e agent");
  // audit T-05: lifetime and scope are chosen, and the master password is asked again
  await page.locator('select[name="mcp-token-days"]').selectOption("30");
  await page.locator('select[name="mcp-token-scope"]').selectOption("read");
  await page.getByRole("button", { name: "Create token" }).click();
  await page.getByText("Enter your master password to create a token.").waitFor({ timeout: 30_000 });
  ok(true, "MCP token: the master password is asked for");
  await page.locator('input[name="mcp-master"]').fill("not the master password");
  expect403 = true;
  await page.getByRole("button", { name: "Create token" }).click();
  await page.getByText("Wrong master password.").waitFor({ timeout: 60_000 });
  expect403 = false;
  ok(true, "MCP token: a wrong master password is refused");
  await page.locator('input[name="mcp-master"]').fill(master);
  await page.getByRole("button", { name: "Create token" }).click();
  const mcpToken = (await page.getByTestId("mcp-token").textContent({ timeout: 60_000 })) ?? "";
  ok(/^capmcp_[A-Za-z0-9_-]{43}$/.test(mcpToken), "MCP token shown once");
  const tokenRow = page.getByTestId("mcp-tokens").locator("li").first();
  await tokenRow.locator(".tag", { hasText: "read only" }).waitFor({ timeout: 30_000 });
  const expiresText = (await tokenRow.locator(".sub").textContent()) ?? "";
  ok(/· expires \S/.test(expiresText), `the list shows the scope and the end (${expiresText})`);
  const listedTools = await (await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${mcpToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  })).json();
  ok(!listedTools.result.tools.some((t) => t.name === "create_alias"), "a read-only token does not get create_alias");
  const health = await (await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${mcpToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_health", arguments: {} } }),
  })).json();
  ok(health.result?.structuredContent?.items >= 1 && health.result.structuredContent.aliases_disabled === 1, "the token works against /mcp (counts only)");
  ok(!JSON.stringify(health).includes(item.title), "MCP answer carries no item data");
  if (shots) await page.screenshot({ path: join(shots, "pc-mcp.png"), fullPage: true });
  await page.getByTestId("mcp-tokens").getByRole("button", { name: "Revoke" }).click();
  await page.getByTestId("mcp-tokens").getByText("No tokens.").waitFor({ timeout: 30_000 });
  const after = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${mcpToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
  });
  ok(after.status === 401, "revoked token is refused");
  await page.getByRole("button", { name: "Back" }).click();

  // ---------- emergency access ----------
  const email2 = `e2e-contact-${Date.now()}@example.test`;
  const ctx2 = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const g = await ctx2.newPage();
  g.on("dialog", (d) => d.accept());
  g.on("pageerror", (e) => problems.push(`contact: ${e}`));
  await g.goto(base + "/");
  await g.getByRole("button", { name: "Create an account" }).click();
  await g.getByLabel("Email").fill(email2);
  await g.getByLabel("Master password", { exact: true }).fill("contact walnut ferry master password 1234");
  await g.getByLabel("Repeat master password").fill("contact walnut ferry master password 1234");
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await g.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await g.getByRole("button", { name: "Create account" }).click();
  await g.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await g.getByTestId("recovery-download").click();
  await g.getByRole("button", { name: "Continue" }).click();
  await go(g, "Security/Emergency access");
  await g.locator('[data-testid="contact-code"]', { hasText: "." }).waitFor({ timeout: 30_000 });
  const contact = (await g.getByTestId("contact-code").textContent()) ?? "";
  ok(/^c2\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{43}$/.test(contact), "the contact shows a v2 contact code (c2.<id>.<key hash>)");
  // #1763: the code as a QR code another phone can scan; its modules are those of the code itself
  await g.getByTestId("emergency").getByRole("button", { name: "Show QR code" }).click();
  ok((await g.getByTestId("contact-qr").locator("svg.qr path").getAttribute("d")) === qrPath(contact), "the contact code is shown as a QR code of that code");
  const gSecurity = async () => {
    await g.getByRole("button", { name: "Back" }).click();
    await go(g, "Security/Emergency access");
  };

  await go(page, "Security/Emergency access");
  // #1811: named by the old (v1) code of an app from before the post-quantum keys, so the seal is v1 and the
  // contact's app offers its new key later (checked by the upgrade tag before anything is re-sealed)
  const contactId = contact.split(".")[1];
  const contactV1 = `${contactId}.${sql(`SELECT public_key FROM account WHERE id = '${contactId}'`)[0].public_key}`;
  await page.locator('input[name="contact-code"]').fill(contactV1);
  await page.locator('select[name="emergency-access"]').selectOption("view");
  await page.locator('input[name="emergency-wait"]').fill("3");
  await page.getByRole("button", { name: "Add trusted contact" }).click();
  await page.getByTestId("emergency-trusted").getByText(email2).waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("emergency-trusted").getByText("3-day wait · no request").count()) === 1, "grantor lists the trusted contact");
  ok(await page.getByTestId("old-key-notice").isVisible(), "naming a contact by an old code says: old key, ask them to update the app");
  ok((await page.getByTestId("emergency-old-key").count()) === 1, "the contact sealed with the old key is tagged Old key");

  await gSecurity();
  const by = g.getByTestId("emergency-trusted-by");
  await by.getByText(email).waitFor({ timeout: 30_000 });
  // #1811: opening the screen offered the contact's post-quantum key; the grantor checks it and re-seals
  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Security/Emergency access");
  await page.getByTestId("emergency-upgrade-offered").waitFor({ timeout: 30_000 });
  if (shots) await page.getByTestId("emergency").screenshot({ path: join(shots, "pc-emergency-upgrade-offered.png") });
  // a tag the server made up (here: the stored tag with its first byte changed) is refused, nothing sealed
  const realTag = sql(`SELECT upgrade_tag FROM emergency_access WHERE grantee_id = '${contactId}'`)[0].upgrade_tag;
  const badTag = Buffer.from(realTag, "base64url");
  badTag[0] ^= 1;
  sql(`UPDATE emergency_access SET upgrade_tag = '${badTag.toString("base64url")}' WHERE grantee_id = '${contactId}'`);
  await page.getByRole("button", { name: "Seal to their new keys" }).click();
  await page.getByTestId("reseal-refused").waitFor({ timeout: 30_000 });
  ok(/could not be verified, so nothing was sealed/.test((await page.getByTestId("reseal-refused").textContent()) ?? ""), "a made-up upgrade tag is refused with a message");
  ok(sql(`SELECT substr(wrapped_vk, 1, 3) AS p FROM emergency_access WHERE grantee_id = '${contactId}'`)[0].p !== "x2.", "nothing was sealed to the key with the made-up tag");
  sql(`UPDATE emergency_access SET upgrade_tag = '${realTag}' WHERE grantee_id = '${contactId}'`);
  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Security/Emergency access");
  await page.getByRole("button", { name: "Seal to their new keys" }).click();
  await page.getByTestId("reseal-done").waitFor({ timeout: 30_000 });
  ok(sql(`SELECT substr(wrapped_vk, 1, 3) AS p FROM emergency_access WHERE grantee_id = '${contactId}'`)[0].p === "x2.", "the grantor re-sealed the vault key to the contact's checked post-quantum key");
  ok((await page.getByTestId("emergency-old-key").count()) === 0, "no Old key tag after the re-seal");
  await gSecurity();
  await by.getByText(email).waitFor({ timeout: 30_000 });
  ok((await by.getByRole("button", { name: "Open vault" }).count()) === 0, "no vault before a request");
  await by.getByRole("button", { name: "Request access" }).click();
  await by.getByText(/requested — opens in 3 day/).waitFor({ timeout: 30_000 });
  ok((await by.getByRole("button", { name: "Open vault" }).count()) === 0, "no vault during the wait");

  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Security/Emergency access");
  const tr = page.getByTestId("emergency-trusted");
  await tr.getByText(/requested access — opens in 3 day/).waitFor({ timeout: 30_000 });
  ok(true, "grantor sees the pending request and the days left");
  if (shots) await page.getByTestId("emergency").screenshot({ path: join(shots, "pc-emergency-grantor.png") });
  await tr.getByRole("button", { name: "Approve now" }).click();
  await tr.getByText("has access now").waitFor({ timeout: 30_000 });

  await gSecurity();
  await by.getByRole("button", { name: "Open vault" }).click();
  // the export section above imported the items back, so the title is there twice
  await g.getByTestId("emergency-viewer").getByText(item.title).first().waitFor({ timeout: 60_000 });
  ok((await g.getByTestId("emergency-viewer").getByText(item.title).count()) >= 1, "the contact opens the grantor's vault after approval");
  if (shots) await g.getByTestId("emergency").screenshot({ path: join(shots, "pc-emergency-contact.png") });

  await tr.getByRole("button", { name: "Reject" }).click();
  await tr.getByText("3-day wait · no request").waitFor({ timeout: 30_000 });
  await gSecurity();
  await by.getByText("no request").waitFor({ timeout: 30_000 });
  ok((await by.getByRole("button", { name: "Open vault" }).count()) === 0, "rejecting takes the vault away again");
  await ctx2.close();
  await page.getByRole("button", { name: "Back" }).click();

  // ---------- export and import ----------
  await go(page, "Your data/Export");
  let ex = page.getByTestId("export");
  await ex.getByLabel("Master password (asked again for every export)").fill("not the master password");
  await ex.getByLabel("Export password (to open the file later)").fill("export file password 1");
  await ex.getByLabel("Repeat export password").fill("export file password 1");
  await ex.getByRole("button", { name: "Export", exact: true }).click();
  await ex.getByText("Wrong master password.").waitFor({ timeout: 60_000 });
  ok(true, "export refuses a wrong master password");
  // encrypted
  await ex.getByLabel("Master password (asked again for every export)").fill(master);
  await ex.getByLabel("Export password (to open the file later)").fill("export file password 1");
  await ex.getByLabel("Repeat export password").fill("export file password 1");
  const [encDl] = await Promise.all([page.waitForEvent("download"), ex.getByRole("button", { name: "Export", exact: true }).click()]);
  const encText = readFileSync(await encDl.path(), "utf8");
  ok(/\.encrypted\.json$/.test(encDl.suggestedFilename()) && encText.includes('"encrypted": true') && !encText.includes(item.title) && !encText.includes(generated),
    "encrypted export downloads and holds no plaintext");
  // plain JSON shows the warning; the confirm dialog is accepted by the handler above
  await ex.getByLabel("Format").selectOption("csv");
  ok(await ex.getByText("This file will hold every password in clear").isVisible(), "plaintext export shows a warning");
  ok(await ex.getByLabel("Open in a spreadsheet (Excel and the like)").isVisible()
    && !(await ex.getByLabel("Open in a spreadsheet (Excel and the like)").isChecked()), "CSV offers the spreadsheet option, off by default");
  if (shots) await page.screenshot({ path: join(shots, "pc-export.png"), fullPage: true });
  await ex.getByLabel("Master password (asked again for every export)").fill(master);
  const [csvDl] = await Promise.all([page.waitForEvent("download"), ex.getByRole("button", { name: "Export", exact: true }).click()]);
  const csvText = readFileSync(await csvDl.path(), "utf8");
  ok(csvText.startsWith("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp") && csvText.includes(generated),
    "CSV export uses Bitwarden's columns");
  // import the encrypted file back: the items appear twice
  await go(page, "Your data/Import");
  ex = page.getByTestId("import");
  await ex.getByLabel("File", { exact: true }).setInputFiles(await encDl.path());
  await ex.getByLabel("Export password of the file").fill("export file password 1");
  await ex.getByLabel("Same URL and username as an item already there").selectOption("keep");
  await ex.getByRole("button", { name: "Import", exact: true }).click();
  await ex.getByText(/CAP SECURITY export: \d+ added/).waitFor({ timeout: 60_000 });
  // a Chrome CSV with one new login, one duplicate of the file above (skipped by default) and an empty row
  const chromeSecret = `chrome-${randomBytes(6).toString("hex")}`;
  const chromeCsv = `name,url,username,password,note\nFrom Chrome,https://chrome-import.example,cuser,${chromeSecret},\n,,,,\n`;
  const before = sent.length;
  await ex.getByLabel("File", { exact: true }).setInputFiles({ name: "Chrome Passwords.csv", mimeType: "text/csv", buffer: Buffer.from(chromeCsv) });
  await ex.getByLabel("Same URL and username as an item already there").selectOption("skip");
  await ex.getByRole("button", { name: "Import", exact: true }).click();
  await ex.getByText("Chrome / Edge (CSV): 1 added, 1 not imported (personal vault).").waitFor({ timeout: 60_000 });
  await ex.getByTestId("import-skipped").locator("summary").click();
  ok(await ex.getByText("row 3: the row is empty").isVisible(), "import lists the rows it could not use, with the reason");
  // #2321: a big file goes in batches and the screen counts n / all while it runs
  {
    let big = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
    for (let i = 0; i < 250; i++) big += `,,login,Bulk ${i},,,,https://bulk${i}.example,u${i},bulk-${i}-${randomBytes(4).toString("hex")},\n`;
    await page.evaluate(() => {
      window.__prog = [];
      const el = document.querySelector('[data-testid="import-progress"]');
      new MutationObserver(() => window.__prog.push(el.textContent)).observe(el, { childList: true, characterData: true, subtree: true });
    });
    const posts0 = sent.filter((r) => r.url.includes("/api/items/batch")).length;
    await ex.getByLabel("File", { exact: true }).setInputFiles({ name: "bitwarden_export.csv", mimeType: "text/csv", buffer: Buffer.from(big) });
    await ex.getByLabel("Same URL and username as an item already there").selectOption("keep");
    await ex.getByRole("button", { name: "Import", exact: true }).click();
    await ex.getByText(/Bitwarden \(CSV\): 250 added/).waitFor({ timeout: 60_000 });
    const prog = await page.evaluate(() => window.__prog);
    ok(["Imported 0 of 250 items (0%)… Estimating the time left…", "Imported 3 of 250 items (1%)… ", "Imported 103 of 250 items (41%)… ", "Imported 250 of 250 items (100%)…"].every((w) => prog.some((t) => t?.startsWith(w))) && prog.some((t) => /\(1%\)… (Less than a minute left\.|About \d+ min left\.)$/.test(t ?? "")),
      `import shows n of all while it runs (${prog.filter(Boolean).join(" | ")})`);
    ok(sent.filter((r) => r.url.includes("/api/items/batch")).length - posts0 === 4, "250 new items go in 4 batch requests (3 first, for the time left, then 100 at a time)");
    ok(await ex.getByTestId("import-progress").isHidden(), "the progress line goes away when the import is done");
  }
  ok(!sent.slice(before).some((r) => `${r.url} ${r.body}`.includes(chromeSecret) || `${r.url} ${r.body}`.includes("chrome-import.example")),
    "Chrome CSV import sends no plaintext");
  // a Safari CSV whose one-time code is counter-based (HOTP): imported, the code kept in the notes, and said so
  await ex.getByLabel("File", { exact: true }).setInputFiles({
    name: "Passwords.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("Title,URL,Username,Password,Notes,OTPAuth\nFrom Safari,https://safari-import.example,suser,spw,,otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP\n"),
  });
  await ex.getByRole("button", { name: "Import", exact: true }).click();
  await ex.getByText("Safari / iCloud Keychain (CSV): 1 added, 1 thing left out of imported items (personal vault).").waitFor({ timeout: 60_000 });
  await ex.getByTestId("import-skipped").locator("summary").click();
  ok(await ex.getByText(/left out — row 2: the one-time code is not a time-based/).isVisible(), "import lists what it left out of an imported item");
  if (shots) await ex.screenshot({ path: join(shots, "pc-import.png") });
  await page.getByRole("button", { name: "Back" }).click();
  ok((await page.getByTestId("items").getByText(item.title).count()) === 2, "encrypted export imports back (item appears twice)");
  ok((await page.getByTestId("items").getByText("From Chrome").count()) === 1, "Chrome CSV import adds the login");

  // ---------- #1665: a site passkey kept in an item (made by the extension; here brought in by a CAP SECURITY file) ----------
  const pkSecret = `PKPRIV${randomBytes(12).toString("hex")}`;
  const pkCred = `PKCRED${randomBytes(8).toString("hex")}`;
  const pkFile = JSON.stringify({
    format: "cap-export", version: 1, encrypted: false,
    items: [{ body: { title: "Passkey Site", url: "https://passkey.example.org", username: "pk-user", passkey: { credentialId: pkCred, rpId: "passkey.example.org", userHandle: "dXNlcg", userName: "pk-user@example.org", userDisplayName: "PK User", privateKey: pkSecret, alg: -7, created_at: Date.UTC(2026, 10, 1), unknown_at: Date.UTC(2026, 11, 1) } } }],
  });
  await go(page, "Your data/Import");
  ex = page.getByTestId("import");
  await ex.getByLabel("File", { exact: true }).setInputFiles({ name: "passkey.json", mimeType: "application/json", buffer: Buffer.from(pkFile) });
  await ex.getByRole("button", { name: "Import", exact: true }).click();
  await ex.getByText(/CAP SECURITY export: 1 added/).waitFor({ timeout: 60_000 });
  await page.getByRole("button", { name: "Back" }).click();
  const pkRow = page.getByTestId("items").locator("li", { hasText: "Passkey Site" });
  await pkRow.waitFor({ timeout: 30_000 });
  ok((await pkRow.getByText("Passkey", { exact: true }).count()) === 1, "passkeys: the list marks an item holding a site passkey");
  await page.getByTestId("passkey-filter").click();
  ok((await page.getByTestId("items").locator("li").count()) === 1 && (await pkRow.count()) === 1, "passkeys: the Has passkey filter shows only that item");
  if (shots) await page.screenshot({ path: join(shots, "pc-passkey-list.png"), fullPage: true });
  await pkRow.locator("button.item").click();
  const pkBox = page.getByTestId("passkey-box");
  await pkBox.waitFor({ timeout: 30_000 });
  ok((await pkBox.getByText("passkey.example.org", { exact: true }).count()) === 1 && (await pkBox.getByText("pk-user@example.org (PK User)").count()) === 1
    && (await pkBox.getByText("Not recorded yet").count()) === 1, "passkeys: the item shows the site, the user, the dates");
  // #1668: the site said (Signal API) it no longer accepts this passkey: marked, kept, removal suggested
  ok((await pkBox.getByTestId("passkey-unknown").count()) === 1 && (await pkBox.getByText("Site stopped accepting it").count()) === 1,
    "passkeys: a passkey the site no longer accepts is marked and removal is suggested");
  const pkHtml = await page.evaluate(() => document.documentElement.outerHTML);
  ok(!pkHtml.includes(pkSecret) && !pkHtml.includes(pkCred), "passkeys: the private key and credential id are nowhere in the page");
  if (shots) await page.screenshot({ path: join(shots, "pc-passkey-item.png"), fullPage: true });
  await pkBox.getByTestId("passkey-remove").click();
  await page.getByTestId("passkey-box").waitFor({ state: "detached", timeout: 30_000 });
  ok((await page.locator('input[name="title"]').inputValue()) === "Passkey Site" && (await page.locator('input[name="username"]').inputValue()) === "pk-user",
    "passkeys: Remove passkey only keeps the item and its login");
  await page.getByRole("button", { name: "Cancel" }).click();
  await page.getByTestId("passkey-filter").waitFor({ state: "hidden", timeout: 30_000 });
  ok((await page.getByTestId("items").locator("li", { hasText: "Passkey Site" }).getByText("Passkey", { exact: true }).count()) === 0, "passkeys: the mark goes with the passkey");

  // ---------- #1670: a Credential Exchange (CXF) file with a passkey; the CXF export warns about the passkeys' keys ----------
  await go(page, "Your data/Import");
  ex = page.getByTestId("import");
  await ex.getByLabel("File", { exact: true }).setInputFiles({
    name: "export.cxf.json", mimeType: "application/json", buffer: readFileSync(new URL("../../../packages/core/test/vectors/cxf-sample.json", import.meta.url)),
  });
  await ex.getByRole("button", { name: "Import", exact: true }).click();
  await ex.getByText(/Credential Exchange \(CXF\): 4 added/).waitFor({ timeout: 60_000 });
  await ex.getByTestId("import-skipped").locator("summary").click();
  ok(await ex.getByText(/Ed site.*ES256/).isVisible(), "CXF import: a passkey that is not ES256 is listed as left out");
  if (shots) await ex.screenshot({ path: join(shots, "pc-import-cxf.png") });
  await page.getByRole("button", { name: "Back" }).click();
  const cxfRow = page.getByTestId("items").locator("li", { hasText: "Shop" }).first();
  await cxfRow.waitFor({ timeout: 30_000 });
  ok((await cxfRow.getByText("Passkey", { exact: true }).count()) === 1, "CXF import: the item carries the passkey");
  await go(page, "Your data/Export");
  const exp = page.getByTestId("export");
  await exp.locator('select[name="export-format"]').selectOption("cxf");
  ok((await exp.getByTestId("export-warn-cxf").isVisible()) && !(await exp.getByTestId("export-warn").isVisible()), "CXF export: the warning names the passkeys' private keys");
  if (shots) await exp.screenshot({ path: join(shots, "pc-export-cxf.png") });

  // ---------- shared vault: add a member after the fingerprint check, remove (key rotation) ----------
  const email3 = `e2e-member-${Date.now()}@example.test`;
  const ctx3 = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 });
  const m = await ctx3.newPage();
  m.on("dialog", (d) => d.accept());
  m.on("pageerror", (e) => problems.push(`member: ${e}`));
  await m.goto(base + "/");
  await m.getByRole("button", { name: "Create an account" }).click();
  await m.getByLabel("Email").fill(email3);
  await m.getByLabel("Master password", { exact: true }).fill("member walnut ferry master password 1234");
  await m.getByLabel("Repeat master password").fill("member walnut ferry master password 1234");
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await m.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await m.getByRole("button", { name: "Create account" }).click();
  await m.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await m.getByTestId("recovery-download").click();
  await m.getByRole("button", { name: "Continue" }).click();
  await go(m, "Sharing/Your contact code");
  await m.locator('[data-testid="my-contact-code"]', { hasText: "." }).waitFor({ timeout: 30_000 });
  const memberCode = (await m.getByTestId("my-contact-code").textContent()) ?? "";
  const memberFp = (await m.getByTestId("my-fingerprint").textContent()) ?? "";
  ok(/^\d{5}( \d{5}){5}$/.test(memberFp), "the member sees their own fingerprint");
  ok(/^c2\./.test(memberCode), "the member's contact code is v2 (#1763)");
  await m.getByRole("button", { name: "Show QR code" }).click();
  ok((await m.getByTestId("my-contact-qr").locator("svg.qr path").getAttribute("d")) === qrPath(memberCode), "the member's contact code is shown as a QR code of that code");
  ok(await m.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "the contact code and QR: no horizontal scroll at phone width");
  if (shots) await m.screenshot({ path: join(shots, "phone-sharing-contact-qr.png"), fullPage: true });
  if (shots) await m.screenshot({ path: join(shots, "phone-sharing-member.png"), fullPage: true });

  await go(page, "Sharing/Shared vaults");
  await page.getByRole("button", { name: "Create a shared vault" }).click();
  const vaultCard = page.locator('[data-testid^="vault-"]').first();
  await vaultCard.waitFor({ timeout: 30_000 });
  // #1763 (scene A): a server that answers the v2 code with another key is refused before anything is sealed
  const fakeV2 = randomBytes(1216).toString("base64url");
  let swapped = 0;
  await page.route("**/api/contacts/**", async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    if (body.public_key_v2) {
      body.public_key_v2 = fakeV2;
      swapped++;
    }
    await route.fulfill({ response: res, json: body });
  });
  let memberPosts = 0;
  const countPosts = (req) => {
    if (req.method() === "POST" && /\/api\/vaults\/[^/]+\/members$/.test(new URL(req.url()).pathname)) memberPosts++;
  };
  page.on("request", countPosts);
  await vaultCard.locator('input[name="member-code"]').fill(memberCode);
  await vaultCard.getByRole("button", { name: "Check code" }).click();
  await page.getByText(/answered with a key that does not match this contact code/).waitFor({ timeout: 30_000 });
  ok(swapped >= 1 && (await vaultCard.getByTestId("fingerprint-check").isHidden()), "a key swapped by the server for a v2 contact code is refused: no fingerprint, no Add member");
  ok(memberPosts === 0, "nothing was sealed or sent for the swapped key");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-contact-swapped.png"), fullPage: true });
  await page.unroute("**/api/contacts/**");
  page.off("request", countPosts);
  // an old (v1) code of the same account still works, with the notice to update the app
  const v1Id = memberCode.split(".")[1];
  const v1Code = `${v1Id}.${sql(`SELECT public_key FROM account WHERE id = '${v1Id}'`)[0].public_key}`;
  await vaultCard.locator('input[name="member-code"]').fill(v1Code);
  await vaultCard.getByRole("button", { name: "Check code" }).click();
  await vaultCard.getByTestId("old-key-notice").waitFor({ timeout: 30_000 });
  ok(/old key/.test((await vaultCard.getByTestId("old-key-notice").textContent()) ?? ""), "a v1 contact code shows: this contact uses an old key, ask them to update the app");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-old-key.png"), fullPage: true });
  // #1811: the member is added by this old code (an app from before the post-quantum keys): sealed with v1
  await vaultCard.locator('select[name="member-role"]').selectOption("write");
  await vaultCard.getByRole("button", { name: "Check code" }).click();
  const fpCheck = vaultCard.getByTestId("fingerprint-check");
  await fpCheck.getByText(email3, { exact: true }).waitFor({ timeout: 30_000 });
  ok((await fpCheck.getByTestId("member-fingerprint").textContent()) === fingerprintV1(v1Code.split(".")[1]), "the owner sees the fingerprint of the key in the code (an older app reads out this one)");
  ok(await fpCheck.getByRole("button", { name: "Add member" }).isDisabled(), "Add member waits for the fingerprint confirmation");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-check.png"), fullPage: true });
  await fpCheck.getByLabel(`${email3} read me the same fingerprint`).check();
  await fpCheck.getByRole("button", { name: "Add member" }).click();
  await page.locator('[data-testid^="vault-"]').first().getByTestId("members").getByText(email3, { exact: true }).waitFor({ timeout: 30_000 });
  ok(true, "the member is listed with their role");

  await page.getByRole("button", { name: "Back" }).click();
  await page.getByRole("button", { name: "New item" }).click();
  ok(await page.getByTestId("attach-shared-note").isHidden(), "the personal vault: no note on shared files");
  await page.getByLabel("Vault").selectOption({ index: 1 });
  ok(await page.getByTestId("attach-shared-note").isVisible(), "a shared vault: the note says files are not scanned (ASVS V5.4.3)");
  await page.getByLabel("Title").fill("Shared door code");
  await page.locator('input[name="item-password"]').fill("door-1234-shared");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Shared door code").waitFor({ timeout: 30_000 });

  await m.getByRole("button", { name: "Back" }).click();
  await go(m, "Sharing/Shared vaults");
  await m.locator('[data-testid^="open-vault-"]').first().waitFor({ timeout: 30_000 });
  await m.getByRole("button", { name: "Back" }).click();
  await m.getByTestId("items").getByText("Shared door code").waitFor({ timeout: 30_000 });
  ok(true, "the member opens the shared vault and sees its item");
  if (shots) await m.screenshot({ path: join(shots, "phone-shared-list.png"), fullPage: true });

  await go(page, "Sharing/Shared vaults");
  await page.locator('[data-testid^="open-vault-"]').first().click();
  ok(/^\/sharing\/vaults\/[A-Za-z0-9_-]+$/.test(new URL(page.url()).pathname), "a shared vault has its own URL");
  const card2 = page.locator('[data-testid^="vault-"]').first();
  await card2.getByTestId("members").getByText(email3, { exact: true }).waitFor({ timeout: 30_000 });
  // 監査 T-60: the key checked when adding is pinned in the vault's roster (an item that is never listed);
  // #1811: the member's app then wrote its own post-quantum key next to it (checked by itself)
  await card2.getByTestId("member-check-checked").waitFor({ timeout: 30_000 });
  ok(/✔ Checked by /.test((await card2.getByTestId("member-check-checked").textContent()) ?? ""), "the added member's key shows as checked");
  // #1811 (phase 2): the owner re-protects the vault: one rotation, the member's seal becomes v2
  await card2.getByTestId("vault-upgrade").getByRole("button", { name: "Re-protect with the new keys" }).waitFor({ timeout: 30_000 });
  ok(sql(`SELECT substr(wrapped_vault_key, 1, 3) AS p FROM vault_member WHERE account_id = '${v1Id}' AND wrapped_vault_key IS NOT NULL`)[0].p !== "x2.", "before: the member added by an old code holds a v1 seal");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-reprotect.png"), fullPage: true });
  // the same box on the owner's phone (390 px), signed in there as well
  {
    const octx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const op = await octx.newPage();
    await op.goto(base + "/");
    await op.getByLabel("Email").fill(email);
    await op.getByLabel("Master password").fill(master);
    await op.getByRole("button", { name: "Sign in", exact: true }).click();
    await op.getByTestId("items").waitFor({ timeout: 60_000 });
    await go(op, "Sharing/Shared vaults");
    await op.locator('[data-testid^="open-vault-"]').first().click();
    await op.getByRole("button", { name: "Re-protect with the new keys" }).waitFor({ timeout: 30_000 });
    ok(await op.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "the re-protect box: no horizontal scroll at phone width");
    if (shots) await op.screenshot({ path: join(shots, "phone-sharing-reprotect.png"), fullPage: true });
    await octx.close();
  }
  await card2.getByRole("button", { name: "Re-protect with the new keys" }).click();
  // the card is drawn again once the rotation went through
  for (let i = 0; i < 60 && sql(`SELECT substr(wrapped_vault_key, 1, 3) AS p FROM vault_member WHERE account_id = '${v1Id}' AND wrapped_vault_key IS NOT NULL`)[0].p !== "x2."; i++) await page.waitForTimeout(1000);
  await page.locator('[data-testid^="vault-"]').first().getByTestId("member-check-checked").waitFor({ timeout: 60_000 });
  ok(sql(`SELECT substr(wrapped_vault_key, 1, 3) AS p FROM vault_member WHERE account_id = '${v1Id}' AND wrapped_vault_key IS NOT NULL`)[0].p === "x2.", "after: the member's seal of the new vault key is v2 (X-Wing)");
  ok(await page.locator('[data-testid^="vault-"]').first().getByTestId("vault-upgrade").isHidden(), "nothing left to re-protect");
  ok((await card2.getByText("You: owner · 1 item", { exact: true }).count()) === 1, "the roster is not counted or listed as an item");
  // the server swaps the member's public key: the list warns instead of trusting it
  // #1763: the pin holds the member's X-Wing key (from the v2 code), so the key the server could swap is public_key_v2
  const memberId = memberCode.split(".")[1];
  const realKey = sql(`SELECT public_key_v2 FROM account WHERE id = '${memberId}'`)[0].public_key_v2;
  const fakeKey = randomBytes(1216).toString("base64url");
  sql(`UPDATE account SET public_key_v2 = '${fakeKey}' WHERE id = '${memberId}'`);
  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Sharing/Shared vaults");
  await page.locator('[data-testid^="open-vault-"]').first().click();
  const card3 = page.locator('[data-testid^="vault-"]').first();
  await card3.getByTestId("member-check-changed").waitFor({ timeout: 30_000 });
  ok(true, "a key swapped by the server shows ⚠ key changed since it was checked");
  ok(/changed since it was checked/.test((await card3.getByTestId("roster-notice").textContent()) ?? ""), "the vault shows a warning above the members");
  await card3.getByRole("button", { name: "Compare fingerprint" }).click();
  ok(((await card3.getByTestId("recheck-fingerprint").textContent()) ?? "") !== memberFp, "comparing again shows the swapped key's fingerprint, which differs from the member's");
  ok(await card3.getByRole("button", { name: "Confirm key" }).isDisabled(), "Confirm key waits for the fingerprint confirmation");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-key-changed.png"), fullPage: true });
  // the member's own phone (390 px) also sees the warning: the server lists a key for them that is not their own
  await go(m, "Sharing/Shared vaults");
  await m.locator('[data-testid^="open-vault-"]').first().click();
  await m.locator('[data-testid^="vault-"]').first().getByTestId("member-check-changed").waitFor({ timeout: 30_000 });
  ok(true, "the member's own device shows ⚠ when the server lists another key for them");
  if (shots) await m.screenshot({ path: join(shots, "phone-sharing-key-changed.png"), fullPage: true });
  ok(await m.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), "the key-changed warning: no horizontal scroll at phone width");
  sql(`UPDATE account SET public_key_v2 = '${realKey}' WHERE id = '${memberId}'`);
  await page.getByRole("button", { name: "Back" }).click();
  await go(page, "Sharing/Shared vaults");
  await page.locator('[data-testid^="open-vault-"]').first().click();
  await page.locator('[data-testid^="vault-"]').first().getByTestId("member-check-checked").waitFor({ timeout: 30_000 });
  ok(true, "with the real key back the member shows as checked again");
  await page.locator('[data-testid^="vault-"]').first().getByRole("button", { name: "Remove" }).click();
  await page.locator('[data-testid^="vault-"]').first().getByTestId("members").getByText(email3, { exact: true }).waitFor({ state: "detached", timeout: 60_000 });
  await page.locator('[data-testid^="vault-"]').first().getByTestId("members").getByText("(you)").waitFor({ timeout: 30_000 });
  ok((await page.locator('[data-testid^="vault-"]').first().getByText(email3).count()) === 0, "removing a member re-keys the vault and drops them");
  await go(m, "Sharing/Shared vaults");
  await m.getByText("You are not in any shared vault yet.").waitFor({ timeout: 30_000 });
  await m.getByRole("button", { name: "Back" }).click();
  ok((await m.getByTestId("items").getByText("Shared door code").count()) === 0, "the removed member no longer sees the shared item");
  await ctx3.close();
  await page.getByRole("button", { name: "Back" }).click();
  ok((await page.getByTestId("items").getByText("Shared door code").count()) === 1, "the owner still opens the shared item after the rotation");

  // ---------- password check (leaked / reused / weak) ----------
  // HIBP is faked with page.route: the only outside request allowed is GET range/<5 hex>.
  const reusedPw = "password1";
  const reusedSha = (await import("node:crypto")).createHash("sha1").update(reusedPw).digest("hex").toUpperCase();
  for (const t of ["Forum A", "Forum B"]) {
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill(t);
    await page.locator('input[name="item-password"]').fill(reusedPw);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByTestId("items").getByText(t).waitFor({ timeout: 30_000 });
  }
  await page.route("https://api.pwnedpasswords.com/**", (r) => {
    const prefix = r.request().url().split("/").pop();
    if (!hibpUp) return r.fulfill({ status: 503, body: "down", headers: { "access-control-allow-origin": "*" } });
    const body = prefix === reusedSha.slice(0, 5) ? `${reusedSha.slice(5)}:2413\r\n0000000000000000000000000000000000A:0` : "0000000000000000000000000000000000A:0";
    return r.fulfill({ status: 200, body, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*" } });
  });
  await go(page, "Check");
  await page.getByTestId("audit-summary").getByText(/leaked/).waitFor({ timeout: 30_000 });
  const auditRow = (t) => page.getByTestId("audit").locator("li", { hasText: t });
  ok((await auditRow("Forum A").locator(".tag.leak", { hasText: "leaked (2,413 times)" }).count()) === 1, "check: a leaked password is flagged with its count");
  ok((await auditRow("Forum A").getByText("reused (2 items)").count()) === 1 && (await auditRow("Forum B").getByText("weak").count()) === 1, "check: reused and weak passwords are flagged");
  // (Example Bank is reused by now: the import above added a copy of it.)
  ok((await auditRow("Shared door code").getByText("no problems found").count()) === 1, "check: a strong unique unleaked password shows no problems");
  // #1671: the daily cron fetched the passkey site list; an item with a password on such a site is listed (matched in the page)
  ok((await fetch(`${base}/__scheduled?cron=0+18+*+*+*`)).ok, "passkey sites: the daily cron runs");
  for (let i = 0; i < 60; i++) {
    const l = await (await fetch(`${base}/api/passkey-sites`)).json();
    if (l.sites["ed.example.net"]) break;
    await new Promise((r) => setTimeout(r, 500));
  }
  await page.getByRole("button", { name: "Check again" }).click();
  await page.getByTestId("passkey-offers-summary").getByText(/can use a passkey/).waitFor({ timeout: 30_000 });
  const pkOffer = page.getByTestId("passkey-offers").locator("li", { hasText: "Ed site" });
  ok((await pkOffer.count()) === 1 && (await pkOffer.getByText("Passkey sign-in").count()) === 1 && (await pkOffer.getByRole("link", { name: "How to add a passkey on this site" }).getAttribute("href")) === "https://ed.example.net/help/passkeys",
    "passkey sites: an item with a password on a passkey site is listed, with the site's help link");
  ok((await page.getByTestId("passkey-offers").locator("li", { hasText: "Shop" }).count()) === 0, "passkey sites: an item that already has a passkey is not listed");
  ok((await page.getByTestId("passkey-credit").getByRole("link", { name: "CC BY 4.0" }).count()) === 1 && (await page.getByTestId("passkey-credit").getByText("2factorauth/passkeys").count()) === 1,
    "passkey sites: the data's credit and licence are on the screen");
  const pkReqs = sent.filter((r) => r.url.includes("/api/passkey-sites"));
  ok(pkReqs.length >= 1 && pkReqs.every((r) => r.method === "GET" && !r.body && new URL(r.url).search === ""), "passkey sites: the page asks for the whole list only (GET, no query, no body)");
  ok(sent.every((r) => !r.url.includes("ed.example.net") && !r.body.includes("ed.example.net")), "passkey sites: no item URL leaves the page in clear");
  if (shots) await page.screenshot({ path: join(shots, "pc-audit.png"), fullPage: true });
  if (shots) {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByTestId("passkey-section").scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "phone-audit-passkeys.png"), fullPage: true });
    await page.setViewportSize({ width: 1280, height: 900 });
  }
  hibpUp = false;
  await page.getByRole("button", { name: "Check again" }).click();
  await page.getByTestId("audit-summary").getByText(/not checked for leaks/).waitFor({ timeout: 30_000 });
  ok((await auditRow("Shared door code").getByText("leak check: unknown").count()) === 1 && (await page.getByTestId("audit").getByText("no problems found").count()) === 0, "check: a failed lookup says unknown, never no problems");
  await auditRow("Forum B").locator("button").click();
  ok((await page.getByLabel("Title").inputValue()) === "Forum B", "check: a row opens that item");
  await page.getByRole("button", { name: "Cancel" }).click();
  const outside = sent.filter((r) => !r.url.startsWith(base) && !r.url.startsWith(`blob:${base}/`));
  ok(outside.length >= 2 && outside.every((r) => /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(r.url) && r.method === "GET"), `the only outside requests are HIBP range/<5 hex> (${outside.length})`);
  ok(sent.every((r) => !r.url.includes(reusedSha) && !r.url.includes(reusedSha.slice(5))), "the full hash and its suffix never leave the browser");
  await page.unroute("https://api.pwnedpasswords.com/**");
  hibpUp = true;

  // ---------- no plaintext on the wire ----------
  const secrets = [firstMaster, master, code, code2, generated, item.title, item.username, "alice.renamed", item.url, item.notes, "Mail account", "hunter2-but-longer", reusedPw];
  const leaks = [];
  for (const r of sent) for (const s of secrets) if (r.url.includes(encodeURIComponent(s)) || r.url.includes(s) || r.body.includes(s)) leaks.push(`${r.method} ${r.url}: ${s}`);
  const apiCalls = sent.filter((r) => r.url.includes("/api/"));
  ok(apiCalls.length >= 8 && leaks.length === 0, `no plaintext in ${apiCalls.length} API requests${leaks.length ? `: ${leaks.join("; ")}` : ""}`);
  ok(sent.every((r) => r.url.startsWith(base) || r.url.startsWith(`blob:${base}/`) || r.url.startsWith("https://api.pwnedpasswords.com/range/")), "no request leaves the vault's own origin except the HIBP range lookups");
  ok(sent.every((r) => !r.body.includes('"prf"') && !/"results"\s*:/.test(r.body)), "no PRF output in any request");
  ok(problems.length === 0, `no console errors or CSP violations${problems.length ? `: ${problems.join(" | ")}` : ""}`);
  await ctx.close();

  // ---------- deleting the account ----------
  {
    const dEmail = plainAfterDelete("e2e-delete");
    const dMaster = "delete me soon walnut master password 1234";
    const dctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
    const d = await dctx.newPage();
    const dProblems = [];
    d.on("pageerror", (e) => dProblems.push(String(e)));
    d.on("console", (msg) => {
      if (msg.type() === "error" && !/status of (401|403)/.test(msg.text())) dProblems.push(msg.text());
    });
    d.on("dialog", (dlg) => dlg.accept());
    await d.goto(base + "/");
    await d.getByRole("button", { name: "Create an account" }).click();
    await d.getByLabel("Email").fill(dEmail);
    await d.getByLabel("Master password", { exact: true }).fill(dMaster);
    await d.getByLabel("Repeat master password").fill(dMaster);
    // audit T-12: a new vault gets a device key by default; this flow uses the password alone
    await d.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await d.getByRole("button", { name: "Create account" }).click();
    await d.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await d.getByTestId("recovery-download").click();
    await d.getByRole("button", { name: "Continue" }).click();
    await d.getByRole("button", { name: "New item" }).click();
    await d.getByLabel("Title").fill("To be deleted");
    await d.getByRole("button", { name: "Save" }).click();
    await d.getByTestId("items").getByText("To be deleted").waitFor({ timeout: 30_000 });
    await go(d, "Account/Delete account");
    const box = d.getByTestId("delete-account");
    await box.scrollIntoViewIfNeeded();
    // the email must be typed, and the master password must be right
    await box.getByLabel("Master password").fill(dMaster);
    await box.getByLabel(`Type ${dEmail} to confirm`).fill("someone@example.test");
    await box.getByRole("button", { name: "Delete my account" }).click();
    await box.getByText(`Type ${dEmail} to confirm.`, { exact: true }).waitFor({ timeout: 10_000 });
    ok(await box.getByTestId("delete-ask").isHidden(), "delete account: a wrong email does not open the last question");
    await box.getByLabel("Master password").fill("not the master password 1234");
    await box.getByLabel(`Type ${dEmail} to confirm`).fill(dEmail);
    // #3910: the first button only opens the question; "Cancel" puts the form back and nothing is deleted
    await box.getByRole("button", { name: "Delete my account" }).click();
    await box.getByTestId("delete-ask").getByText("Really delete all of your data?").waitFor({ timeout: 10_000 });
    ok(await box.getByRole("button", { name: "Delete my account" }).isHidden(), "delete account: the first button is hidden while the last question is open");
    if (shots) await box.screenshot({ path: join(shots, "pc-delete-ask.png") });
    await box.getByTestId("delete-cancel").click();
    ok((await box.getByTestId("delete-ask").isHidden()) && (await box.getByRole("button", { name: "Delete my account" }).isVisible()), "delete account: Cancel closes the last question");
    await box.getByRole("button", { name: "Delete my account" }).click();
    await box.getByTestId("delete-yes").click();
    await box.getByText("Wrong master password.").waitFor({ timeout: 60_000 });
    ok(true, "delete account: a wrong email or master password is refused");
    if (shots) {
      await box.screenshot({ path: join(shots, "pc-delete-account.png") });
      await d.setViewportSize({ width: 390, height: 844 });
      await box.scrollIntoViewIfNeeded();
      await box.screenshot({ path: join(shots, "phone-delete-account.png") });
      await box.getByLabel("Master password").fill(dMaster);
      await box.getByRole("button", { name: "Delete my account" }).click();
      await box.getByTestId("delete-ask").waitFor({ timeout: 10_000 });
      await box.scrollIntoViewIfNeeded();
      await box.screenshot({ path: join(shots, "phone-delete-ask.png") });
      ok(!(await d.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "delete account: the last question has no horizontal scroll at phone width");
      await box.getByTestId("delete-cancel").click();
      ok(!(await d.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "delete account: no horizontal scroll at phone width");
      await d.setViewportSize({ width: 1280, height: 860 });
    }
    await box.getByLabel("Master password").fill(dMaster);
    await box.getByRole("button", { name: "Delete my account" }).click();
    await box.getByTestId("delete-yes").click();
    await d.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 60_000 });
    ok(true, "delete account: back to sign in with a notice");
    const pre = await (await fetch(`${base}/api/prelogin`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: dEmail }) })).json();
    ok(pre.kdf?.m === 65536 && pre.kdf?.t === 3 && !pre.device_key, `delete account: the gone address gets the plain made-up prelogin answer (${JSON.stringify(pre.kdf)}, device_key ${pre.device_key})`);
    await d.getByLabel("Email").fill(dEmail);
    await d.getByLabel("Master password").fill(dMaster);
    // by now this run has made many sign-ins from 127.0.0.1: empty the per-ip counters so the answer is
    // the account check itself, not the per-ip limit (the limit's values are not changed)
    sql("DELETE FROM login_limit WHERE key LIKE 'ip:%' OR key LIKE 'pre:%'");
    await d.getByRole("button", { name: "Sign in", exact: true }).click();
    await d.getByText("Wrong email or master password.", { exact: true }).waitFor({ timeout: 60_000 });
    ok((await d.getByTestId("items").count()) === 0, "delete account: the deleted account cannot sign in");
    ok(dProblems.length === 0, `delete account: no console errors${dProblems.length ? `: ${dProblems.join(" | ")}` : ""}`);
    await dctx.close();
  }

  // ---------- sign-up with the device key on by default (audit T-12) ----------
  {
    const kEmail = `e2e-dk-${Date.now()}@example.test`;
    const kMaster = "device key by default master password";
    const kctx = await browser.newContext({ acceptDownloads: true });
    const kp = await kctx.newPage();
    await kp.goto(base + "/");
    await kp.getByRole("button", { name: "Create an account" }).click();
    await kp.getByLabel("Email").fill(kEmail);
    await kp.getByLabel("Master password", { exact: true }).fill(kMaster);
    await kp.getByLabel("Repeat master password").fill(kMaster);
    const box = kp.getByLabel("Keep a second key on this device (recommended)");
    ok(await box.isChecked(), "sign-up: the device key is on by default");
    if (shots) await kp.screenshot({ path: join(shots, "pc-register-dk.png"), fullPage: true });
    await kp.getByRole("button", { name: "Create account" }).click();
    await kp.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    const kCode = (await kp.getByTestId("recovery-code").textContent()).trim();
    const kKey = (await kp.getByTestId("kit-device-key").getByTestId("device-key").textContent()).trim();
    ok(/^CAPK(-[A-Z2-7]{1,5}){6}$/.test(kKey), "sign-up: the emergency kit shows the device key");
    ok(await kp.getByRole("heading", { name: "Your emergency kit" }).isVisible(), "sign-up: the screen is the emergency kit");
    if (shots) await kp.screenshot({ path: join(shots, "pc-kit-dk.png"), fullPage: true });
    const [kdl] = await Promise.all([kp.waitForEvent("download"), kp.getByTestId("recovery-download").click()]);
    const kit = readFileSync(await kdl.path(), "utf8");
    ok(kit.includes(kCode) && kit.includes(kKey) && kdl.suggestedFilename() === "cap-security-emergency-kit.txt", "sign-up: the downloaded kit holds the recovery code and the device key");
    const cont = kp.getByRole("button", { name: "Continue" });
    ok(await cont.isVisible() && (await cont.isDisabled()), "sign-up: Continue waits until the owner ticks that the kit is saved");
    await kp.getByLabel("I saved the recovery code and the device key somewhere I can find them").check();
    await cont.click();
    await kp.getByTestId("account-menu").waitFor({ timeout: 60_000 });
    const pre = await (await fetch(`${base}/api/prelogin`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: kEmail }) })).json();
    ok(pre.device_key === true, "sign-up: the account is made with the device key on (account.device_key = 1)");
    await kctx.close();
    // another device: asks for the device key, then opens
    const octx = await browser.newContext();
    const op = await octx.newPage();
    await op.goto(base + "/");
    await op.getByLabel("Email").fill(kEmail);
    await op.getByLabel("Master password").fill(kMaster);
    await op.getByRole("button", { name: "Sign in", exact: true }).click();
    await op.getByLabel("Device key").waitFor({ timeout: 60_000 });
    ok(true, "sign-up: a new device asks for the device key");
    await op.getByLabel("Device key").fill(kKey);
    await op.getByRole("button", { name: "Sign in", exact: true }).click();
    await op.getByTestId("account-menu").waitFor({ timeout: 60_000 });
    ok(true, "sign-up: the key from the kit opens the vault on the new device");
    if (shots) {
      const phone = await browser.newContext({ ...devices["iPhone 13"] });
      const pp = await phone.newPage();
      await pp.goto(base + "/");
      await pp.getByRole("button", { name: "Create an account" }).click();
      await pp.getByTestId("register-device-key").waitFor();
      await pp.screenshot({ path: join(shots, "phone-register-dk.png"), fullPage: true });
      ok(!(await pp.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "sign-up: no horizontal scroll at phone width");
      await phone.close();
    }
    await octx.close();
  }

  // ---------- change the master password (ASVS V6.2.2・#1469) ----------
  // another device (@cap/core in node, as the CLI) stays signed in; the web page changes the password;
  // the other device's session ends, the old password no longer opens the vault and the new one does
  {
    const { CapClient } = await import("@cap/core");
    const cEmail = `e2e-chpw-${Date.now()}@example.test`;
    const cOld = "orchid lantern ferry 4821 old";
    const cNew = "maple tunnel quartz 9930 new";
    const other = new CapClient(base);
    await other.register(cEmail, cOld);
    await other.login(cEmail, cOld);
    await other.sync();
    const cctx = await browser.newContext();
    const cp = await cctx.newPage();
    const cProblems = [];
    cp.on("pageerror", (e) => cProblems.push(String(e)));
    cp.on("console", (m) => m.type() === "error" && cProblems.push(`${m.text()} (${m.location()?.url ?? "?"})`));
    await cp.goto(base + "/");
    await cp.getByLabel("Email").fill(cEmail);
    await cp.getByLabel("Master password").fill(cOld);
    await cp.getByRole("button", { name: "Sign in", exact: true }).click();
    await cp.getByTestId("account-menu").waitFor({ timeout: 60_000 });
    await go(cp, "Security/Master password");
    const sec = cp.getByTestId("master-password-section");
    await sec.waitFor();
    ok(new URL(cp.url()).pathname === "/security/master-password", "change password: the page has its own URL");
    const fill = async (cur, a, b = a) => {
      await sec.getByLabel("Current master password").fill(cur);
      await sec.getByLabel("New master password", { exact: true }).fill(a);
      await sec.getByLabel("Repeat new master password").fill(b);
      await sec.getByRole("button", { name: "Change master password" }).click();
    };
    await fill(cOld, "capsecurity2026");
    await sec.getByRole("alert").filter({ hasText: "easy-to-guess words" }).waitFor({ timeout: 10_000 });
    ok(true, "change password: a context-word password is refused");
    await fill(cOld, "password123456");
    await sec.getByRole("alert").filter({ hasText: "most common passwords" }).waitFor({ timeout: 10_000 });
    ok(true, "change password: a common password is refused");
    await fill("not the current master password", cNew);
    await sec.getByRole("alert").filter({ hasText: "Wrong master password." }).waitFor({ timeout: 60_000 });
    ok(true, "change password: a wrong current password is refused");
    if (shots) await cp.screenshot({ path: join(shots, "pc-change-master.png"), fullPage: true });
    await fill(cOld, cNew);
    await sec.getByTestId("master-password-changed").waitFor({ timeout: 60_000 });
    ok(true, "change password: changed");
    let kicked = false;
    try {
      await other.sync();
    } catch (e) {
      kicked = e?.status === 401;
    }
    ok(kicked, "change password: the other device's session is signed out (401)");
    const loginWith = async (pw) => {
      const c = new CapClient(base);
      try {
        await c.login(cEmail, pw);
        return true;
      } catch {
        return false;
      }
    };
    ok(!(await loginWith(cOld)), "change password: the old password no longer opens the vault");
    ok(await loginWith(cNew), "change password: the new password opens the vault");
    ok(cProblems.length === 0, `change password: no console errors${cProblems.length ? `: ${cProblems.join(" | ")}` : ""}`);
    if (shots) {
      const phone = await browser.newContext({ ...devices["iPhone 13"] });
      const pp = await phone.newPage();
      await pp.goto(base + "/");
      await pp.getByLabel("Email").fill(cEmail);
      await pp.getByLabel("Master password").fill(cNew);
      await pp.getByRole("button", { name: "Sign in", exact: true }).click();
      await pp.getByTestId("account-menu").waitFor({ timeout: 60_000 });
      await pp.goto(base + "/security/master-password");
      await pp.getByTestId("master-password-section").waitFor({ timeout: 60_000 });
      await pp.screenshot({ path: join(shots, "phone-change-master.png"), fullPage: true });
      ok(!(await pp.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "change password: no horizontal scroll at phone width");
      await phone.close();
    }
    await cctx.close();
  }

  // ---------- approve page: number matching (audit T-29) ----------
  // a sign-in started elsewhere (here: @cap/core in node, as the CLI does) with the authenticator app on;
  // the owner opens the approve link, is asked whether they started it, sees a coarse device and place,
  // and must pick the number the starting device shows
  {
    const { CapClient } = await import("@cap/core");
    const aEmail = `e2e-approve-${Date.now()}@example.test`;
    const aMaster = "approve page master password, long enough";
    const setupC = new CapClient(base);
    await setupC.register(aEmail, aMaster);
    await setupC.login(aEmail, aMaster);
    const setup = await setupC.setupTotp(aEmail, aMaster);
    await setupC.enableTotp(totpAt(setup.secret, Date.now()));
    let stepSeen;
    const seen = new Promise((r) => (stepSeen = r));
    const cli = new CapClient(base);
    const signedIn = cli.login(aEmail, aMaster, { secondFactor: async (step) => (stepSeen(step), step.poll()) });
    const step = await seen;
    ok(Number.isInteger(step.match) && step.match >= 10 && step.match <= 99, "approve: the starting device gets a 2-digit number");
    const actx = await browser.newContext();
    const ap = await actx.newPage();
    await ap.goto(step.approveUrl);
    await ap.getByTestId("approve-ask").waitFor({ timeout: 30_000 });
    ok(await ap.getByText("Did you start this sign-in yourself?").isVisible(), "approve: the page asks whether you started the sign-in");
    ok(await ap.getByText("If someone asked you by phone or message to press approve, do not.").isVisible(), "approve: the page warns about being asked to approve");
    const device = (await ap.getByTestId("approve-device").textContent()).trim();
    const network = (await ap.getByTestId("approve-network").textContent()).trim();
    ok(!/\d+\.\d+/.test(device) && device.length < 40, `approve: the device is only browser and OS (${device})`);
    ok(network === "unknown" || /\.x$|::\/48$|^onion$/.test(network), `approve: the address is cut down to its network (${network})`);
    const picks = await ap.getByTestId("approve-numbers").locator('input[type="radio"]').evaluateAll((els) => els.map((e) => Number(e.value)));
    ok(picks.length === 3 && picks.includes(step.match), "approve: three numbers to pick from, one of them the right one");
    ok(!(await ap.locator("body").textContent()).includes(`pick ${step.match}`), "approve: the page does not say which number is right");
    if (shots) await ap.screenshot({ path: join(shots, "pc-approve.png"), fullPage: true });
    // no number picked: refused before anything is sent
    await ap.locator('input[name="second-code"]').fill(totpAt(setup.secret, Date.now()));
    await ap.getByRole("button", { name: "Continue" }).click();
    await ap.getByText("Pick the number shown where you are signing in.").waitFor({ timeout: 10_000 });
    ok(true, "approve: without a number the approval is refused");
    // a wrong number: refused by the server
    const wrong = picks.find((n) => n !== step.match);
    await ap.getByLabel(String(wrong), { exact: true }).check();
    await ap.locator('input[name="second-code"]').fill(totpAt(setup.secret, Date.now()));
    await ap.getByRole("button", { name: "Continue" }).click();
    await ap.getByText(/^That is not the number shown where you are signing in\./).waitFor({ timeout: 30_000 });
    ok(true, "approve: a wrong number is refused");
    // the right number and the code: approved, and the starting device finishes by itself
    await ap.getByLabel(String(step.match), { exact: true }).check();
    // the code that turned the app on is used and a future step is not taken (ASVS V6.5.5): the next 30 s step
    await new Promise((r) => setTimeout(r, 30_000 - (Date.now() % 30_000) + 1500));
    await ap.locator('input[name="second-code"]').fill(totpAt(setup.secret, Date.now()));
    await ap.getByRole("button", { name: "Continue" }).click();
    await ap.getByRole("heading", { name: "Sign-in approved" }).waitFor({ timeout: 30_000 });
    await signedIn;
    ok(!!cli.token, "approve: the right number approves and the starting device is signed in");
    await actx.close();
    if (shots) {
      // the same page at phone width (a new sign-in)
      let s2;
      const seen2 = new Promise((r) => (s2 = r));
      const cli2 = new CapClient(base);
      // only looked at: the app's codes of this time window are used up, so this sign-in is left to expire
      const stopPoll = new AbortController();
      const signed2 = cli2.login(aEmail, aMaster, { secondFactor: async (st) => (s2(st), st.poll(stopPoll.signal)) }).catch(() => {});
      const st2 = await seen2;
      const pctx = await browser.newContext({ ...devices["iPhone 13"] });
      const pp = await pctx.newPage();
      await pp.goto(st2.approveUrl);
      await pp.getByTestId("approve-numbers").waitFor({ timeout: 30_000 });
      await pp.getByLabel(String(st2.match), { exact: true }).check();
      await pp.screenshot({ path: join(shots, "phone-approve.png"), fullPage: true });
      ok(!(await pp.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "approve: no horizontal scroll at phone width");
      stopPoll.abort();
      await signed2;
      await pctx.close();
    }
  }

  // ---------- phone width ----------
  if (shots) {
    const phone = await browser.newContext({ ...devices["iPhone 13"] });
    const p2 = await phone.newPage();
    await p2.goto(base + "/");
    await p2.getByLabel("Email").fill(email);
    await p2.getByLabel("Master password").fill(master);
    await p2.screenshot({ path: join(shots, "phone-signin.png") });
    await p2.getByRole("button", { name: "Sign in", exact: true }).click();
    await p2.getByTestId("items").getByText(item.title).first().waitFor({ timeout: 60_000 });
    await p2.screenshot({ path: join(shots, "phone-list.png") });
    await p2.getByTestId("items").getByText(item.title).first().click();
    await p2.screenshot({ path: join(shots, "phone-edit.png"), fullPage: true });
    await p2.getByRole("button", { name: "Cancel" }).click();
    await p2.getByTestId("items").getByText(item.title).first().click();
    await p2.locator('input[name="totp"]').fill("JBSWY3DPEHPK3PXP");
    await p2.getByTestId("totp-code").waitFor({ timeout: 10_000 });
    await p2.screenshot({ path: join(shots, "phone-totp.png"), fullPage: true });
    await p2.getByRole("button", { name: "Cancel" }).click();
    await go(p2, "Security/Signed-in devices");
    await p2.getByTestId("sessions").locator("li").first().waitFor();
    await p2.screenshot({ path: join(shots, "phone-security.png"), fullPage: true });
    await p2.getByRole("button", { name: "Back" }).click();
    await p2.route("https://api.pwnedpasswords.com/**", (r) => r.fulfill({ status: 200, body: "0000000000000000000000000000000000A:0", headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*" } }));
    await go(p2, "Check");
    await p2.getByTestId("audit-summary").getByText(/leaked/).waitFor({ timeout: 30_000 });
    await p2.screenshot({ path: join(shots, "phone-audit.png"), fullPage: true });
    ok(!(await p2.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "check screen: no horizontal scroll at phone width");
    await p2.getByRole("button", { name: "Back" }).click();
    await go(p2, "Your data/Export");
    await p2.getByTestId("export").screenshot({ path: join(shots, "phone-export.png") });
    await go(p2, "Your data/Import");
    await p2.getByTestId("import").screenshot({ path: join(shots, "phone-import.png") });
    const overflow = await p2.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
    ok(!overflow, "no horizontal scroll at phone width");
    await phone.close();
  }
} finally {
  await browser.close();
  child.kill("SIGTERM");
  try {
    // workerd can still hold the folder for a moment after kill (EPERM on Windows)
    try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
  } catch {}
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
