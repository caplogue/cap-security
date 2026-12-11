// End-to-end check of the web vault in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/web/test/e2e.mjs [--shots DIR]
//
// Checks: register → recovery code → add item → sign out → sign in → item
// decrypts; edit and delete; passkey unlock with a PRF authenticator and the
// password fallback without PRF; recovery code → new password → new code; no plaintext (master password, item fields) in any
// request URL or body; 15 minutes without activity locks the vault; strict CSP
// with no violations; email aliases (create for an item, leak flag from an
// authenticated third-party sender, disable), remote MCP tokens and emergency
// access (contact code, request, approve, open, reject), shared vaults (fingerprint
// check before adding a member, shared item, removal with key rotation).
import { execFileSync, spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium, devices } = require("playwright");
const QRCode = require("qrcode");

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
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe" });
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

const port = 20000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open",
    "--var", "ALIAS_DOMAIN:alias.example.com",
    // wrangler.jsonc carries the hosted operator values; this test runs the open edition
    ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "ONION_ORIGIN"].flatMap((k) => ["--var", `${k}:`]), "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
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
  const page = await ctx.newPage();
  await page.clock.install();
  const problems = [];
  // false while the test makes the faked HIBP answer 503 on purpose
  let hibpUp = true;
  // true while the test gives a wrong master password on purpose (the server answers 403)
  let expect403 = false;
  page.on("console", (m) => {
    // 401s are expected: the test deliberately tries the old password and a used recovery code.
    if (m.type() === "error" && !/status of 401/.test(m.text()) && !(!hibpUp && /status of 503/.test(m.text())) && !(expect403 && /status of 403/.test(m.text()))) problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(String(e)));
  const sent = [];
  page.on("request", (r) => sent.push({ url: r.url(), method: r.method(), body: r.postData() ?? "" }));
  page.on("dialog", (d) => d.accept());

  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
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
  await page.getByTestId("account-menu").click();
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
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
  // within the auto-lock window a reload keeps the vault open (keepopen.ts, 2026-12-08) and opens the same page
  await page.getByTestId("sessions").locator("li").first().waitFor({ timeout: 60_000 });
  ok((await page.getByLabel("Master password").count()) === 0, "a reload within the auto-lock window keeps the vault open");
  ok(new URL(page.url()).pathname === "/security/devices", "a reload keeps the page");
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
    await other.close();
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
  await page.waitForFunction(() => /@/.test(document.querySelector('input[name="username"]')?.value ?? ""), null, { timeout: 30_000 });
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
  await g.getByLabel("Master password", { exact: true }).fill("contact master password 1234");
  await g.getByLabel("Repeat master password").fill("contact master password 1234");
  await g.getByRole("button", { name: "Create account" }).click();
  await g.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await g.getByTestId("recovery-download").click();
  await g.getByRole("button", { name: "Continue" }).click();
  await go(g, "Security/Emergency access");
  await g.locator('[data-testid="contact-code"]', { hasText: "." }).waitFor({ timeout: 30_000 });
  const contact = (await g.getByTestId("contact-code").textContent()) ?? "";
  ok(/^[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{43}$/.test(contact), "the contact shows a contact code");
  const gSecurity = async () => {
    await g.getByRole("button", { name: "Back" }).click();
    await go(g, "Security/Emergency access");
  };

  await go(page, "Security/Emergency access");
  await page.locator('input[name="contact-code"]').fill(contact);
  await page.locator('select[name="emergency-access"]').selectOption("view");
  await page.locator('input[name="emergency-wait"]').fill("3");
  await page.getByRole("button", { name: "Add trusted contact" }).click();
  await page.getByTestId("emergency-trusted").getByText(email2).waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("emergency-trusted").getByText("3-day wait · no request").count()) === 1, "grantor lists the trusted contact");

  await gSecurity();
  const by = g.getByTestId("emergency-trusted-by");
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

  // ---------- shared vault: add a member after the fingerprint check, remove (key rotation) ----------
  const email3 = `e2e-member-${Date.now()}@example.test`;
  const ctx3 = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2 });
  const m = await ctx3.newPage();
  m.on("dialog", (d) => d.accept());
  m.on("pageerror", (e) => problems.push(`member: ${e}`));
  await m.goto(base + "/");
  await m.getByRole("button", { name: "Create an account" }).click();
  await m.getByLabel("Email").fill(email3);
  await m.getByLabel("Master password", { exact: true }).fill("member master password 1234");
  await m.getByLabel("Repeat master password").fill("member master password 1234");
  await m.getByRole("button", { name: "Create account" }).click();
  await m.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await m.getByTestId("recovery-download").click();
  await m.getByRole("button", { name: "Continue" }).click();
  await go(m, "Sharing/Your contact code");
  await m.locator('[data-testid="my-contact-code"]', { hasText: "." }).waitFor({ timeout: 30_000 });
  const memberCode = (await m.getByTestId("my-contact-code").textContent()) ?? "";
  const memberFp = (await m.getByTestId("my-fingerprint").textContent()) ?? "";
  ok(/^\d{5}( \d{5}){5}$/.test(memberFp), "the member sees their own fingerprint");
  if (shots) await m.screenshot({ path: join(shots, "phone-sharing-member.png"), fullPage: true });

  await go(page, "Sharing/Shared vaults");
  await page.getByRole("button", { name: "Create a shared vault" }).click();
  const vaultCard = page.locator('[data-testid^="vault-"]').first();
  await vaultCard.waitFor({ timeout: 30_000 });
  await vaultCard.locator('input[name="member-code"]').fill(memberCode);
  await vaultCard.locator('select[name="member-role"]').selectOption("write");
  await vaultCard.getByRole("button", { name: "Check code" }).click();
  const fpCheck = vaultCard.getByTestId("fingerprint-check");
  await fpCheck.getByText(email3, { exact: true }).waitFor({ timeout: 30_000 });
  ok((await fpCheck.getByTestId("member-fingerprint").textContent()) === memberFp, "the owner sees the same fingerprint the member reads out");
  ok(await fpCheck.getByRole("button", { name: "Add member" }).isDisabled(), "Add member waits for the fingerprint confirmation");
  if (shots) await page.screenshot({ path: join(shots, "pc-sharing-check.png"), fullPage: true });
  await fpCheck.getByLabel(`${email3} read me the same fingerprint`).check();
  await fpCheck.getByRole("button", { name: "Add member" }).click();
  await page.locator('[data-testid^="vault-"]').first().getByTestId("members").getByText(email3, { exact: true }).waitFor({ timeout: 30_000 });
  ok(true, "the member is listed with their role");

  await page.getByRole("button", { name: "Back" }).click();
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Vault").selectOption({ index: 1 });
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
  await card2.getByRole("button", { name: "Remove" }).click();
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
  if (shots) await page.screenshot({ path: join(shots, "pc-audit.png"), fullPage: true });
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
    const dEmail = `e2e-delete-${Date.now()}@example.test`;
    const dMaster = "delete me master password 1234";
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
    await box.getByLabel("Master password").fill("not the master password 1234");
    await box.getByLabel(`Type ${dEmail} to confirm`).fill(dEmail);
    await box.getByRole("button", { name: "Delete my account" }).click();
    await box.getByText("Wrong master password.").waitFor({ timeout: 60_000 });
    ok(true, "delete account: a wrong email or master password is refused");
    if (shots) {
      await box.screenshot({ path: join(shots, "pc-delete-account.png") });
      await d.setViewportSize({ width: 390, height: 844 });
      await box.scrollIntoViewIfNeeded();
      await box.screenshot({ path: join(shots, "phone-delete-account.png") });
      ok(!(await d.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)), "delete account: no horizontal scroll at phone width");
      await d.setViewportSize({ width: 1280, height: 860 });
    }
    await box.getByLabel("Master password").fill(dMaster);
    await box.getByRole("button", { name: "Delete my account" }).click();
    await d.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 60_000 });
    ok(true, "delete account: back to sign in with a notice");
    await d.getByLabel("Email").fill(dEmail);
    await d.getByLabel("Master password").fill(dMaster);
    await d.getByRole("button", { name: "Sign in", exact: true }).click();
    // refused: by now this run has made many sign-ins from 127.0.0.1, so the per-ip limit may answer first
    await d.getByText(/^(Wrong email or master password\.|Too many attempts\. Wait 15 minutes and try again\.)$/).waitFor({ timeout: 60_000 });
    ok((await d.getByTestId("items").count()) === 0, "delete account: the deleted account cannot sign in");
    ok(dProblems.length === 0, `delete account: no console errors${dProblems.length ? `: ${dProblems.join(" | ")}` : ""}`);
    await dctx.close();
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
