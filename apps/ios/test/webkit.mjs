// The iOS app's page, checked in WebKit (Safari's engine) on any computer (v0.40).
// The app shows App/web/vault.html with loadSimulatedRequest under the server's origin and the
// headers of csp.txt; here Playwright answers the page's navigation the same way, and everything
// else (the API) goes to the real Worker on this computer (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/ios/scripts/copy-web.mjs --test 8798
//   node apps/ios/test/webkit.mjs [--shots DIR] [--browser chromium]
//
// Checks: the page starts under its strict policy (no inline code but its own, nothing blocked);
// the vault's code is never asked of the server; register, add an item, lock and unlock; the AutoFill
// extension's picker lists only the logins for the asked host and hands back the tapped one (audit T-38).
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pw = require("playwright");

const PORT = 8798;
const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..", "App", "web");
const serverDir = join(here, "..", "..", "server");
const wrangler = join(here, "..", "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const base = `http://localhost:${PORT}`;
if (readFileSync(join(web, "origin.txt"), "utf8").trim() !== base) throw new Error(`copy the web vault for the test first: node apps/ios/scripts/copy-web.mjs --test ${PORT}`);
const arg = (n) => (process.argv.indexOf(n) > 0 ? process.argv[process.argv.indexOf(n) + 1] : "");
const shots = arg("--shots");
if (shots) mkdirSync(shots, { recursive: true });
const engine = arg("--browser") || "webkit";
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

// the headers the app sends with its page (VaultViewController.swift)
const headers = (csp) => ({
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": csp,
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cache-control": "no-store, no-transform",
});
const vaultHtml = readFileSync(join(web, "vault.html"));
const cspVault = readFileSync(join(web, "csp.txt"), "utf8").trim();

// ---------- the server on this computer ----------
const persist = mkdtempSync(join(tmpdir(), "cap-ios-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(PORT), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${base}`,
    "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let wlog = "";
child.stdout.on("data", (d) => (wlog += d));
child.stderr.on("data", (d) => (wlog += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
  await sleep(500);
}

const browser = await pw[engine].launch();
try {
  const ctx = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
    isMobile: engine !== "firefox",
    hasTouch: true,
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/0.40.0",
    locale: "en-US",
    serviceWorkers: "block",
  });
  const asked = [];
  // a navigation inside the vault's origin gets the app's own page, as loadSimulatedRequest does
  await ctx.route(`${base}/**`, async (route) => {
    const req = route.request();
    const p = new URL(req.url()).pathname;
    if (/^\/(app\.js|app\.css|index\.html|sw\.js)$/.test(p)) asked.push(p);
    if (req.isNavigationRequest() && !p.startsWith("/api")) return route.fulfill({ status: 200, headers: headers(cspVault), body: vaultHtml });
    return route.continue();
  });
  // every violation is reported by the page itself, with where it came from: Playwright's WebKit puts
  // its own inline stylesheet into the page (from web-inspector://), which the policy refuses; that
  // one is the test tool's, not the app's, so it is not counted
  await ctx.addInitScript(() =>
    document.addEventListener("securitypolicyviolation", (e) => {
      if (!/web-inspector:\/\//.test(String(new Error().stack))) console.log("CSP-VIOLATION " + JSON.stringify({ directive: e.violatedDirective, file: e.sourceFile, line: e.lineNumber, sample: e.sample, blocked: e.blockedURI }));
    }),
  );
  // audit T-38: the app's Keychain bridge (DeviceKeyBridge.swift), played by this test: it answers the
  // vault's own top frame only, with a promise, and keeps the keys here (out of the page's storage)
  const keychain = new Map();
  await ctx.exposeBinding("__capKeysNative", ({ frame, page: pg }, m) => {
    if (frame !== pg.mainFrame() || new URL(frame.url()).origin !== base) return { ok: false, error: "not the vault" };
    const account = String(m?.email ?? "").trim().toLowerCase();
    if (m?.op === "get") return { ok: true, key: keychain.get(account) ?? "" };
    if (m?.op === "set" && typeof m.key === "string" && m.key) return keychain.set(account, m.key), { ok: true };
    if (m?.op === "remove") return keychain.delete(account), { ok: true };
    return { ok: false, error: "bad request" };
  });
  // #5218: the app's capVaultState (Shared/VaultStateBridge.swift), played by this test: what the page says is
  // kept here as the shared Keychain item, and read as the extension reads it (CapBundle VaultState.staysOpen)
  const vaultStates = [];
  await ctx.exposeBinding("__capVaultStateNative", ({ frame, page: pg }, m) => {
    if (frame !== pg.mainFrame() || new URL(frame.url()).origin !== base) return;
    let o = null;
    try {
      o = JSON.parse(m);
    } catch {}
    if (typeof m === "string" && m.length <= 256 && o?.op === "state" && typeof o.open === "boolean" && (o.until === null || (typeof o.until === "number" && o.until >= 0))) vaultStates.push({ open: o.open, until: o.open ? o.until : null });
  });
  const appOpen = () => {
    const st = vaultStates.at(-1);
    return !!st && st.open && (st.until === null || Date.now() < st.until);
  };
  await ctx.addInitScript(() => {
    const capKeys = { postMessage: (m) => window.__capKeysNative(m) };
    // a plain message handler: postMessage answers nothing
    const capVaultState = { postMessage: (m) => void window.__capVaultStateNative(m) };
    try {
      window.webkit = Object.assign(window.webkit ?? {}, { messageHandlers: Object.assign(window.webkit?.messageHandlers ?? {}, { capKeys, capVaultState }) });
    } catch {}
  });
  const page = await ctx.newPage();
  const problems = [];
  let step = "start";
  // Playwright's WebKit adds its own stylesheet to the page while it takes a screenshot, which the
  // page's policy refuses: not the app's doing, so messages while it does are not counted
  let snapping = false;
  const snap = async (name) => {
    if (!shots) return;
    snapping = true;
    await page.screenshot({ path: join(shots, name) });
    await sleep(300);
    snapping = false;
  };
  page.on("pageerror", (e) => problems.push(String(e) + " " + String(e.stack).slice(0, 600)));
  page.on("console", (m) => {
    const t = m.text();
    if (t.startsWith("CSP-VIOLATION ")) return problems.push(`[${step}] ${t}`);
    // the browser's own line for a refused stylesheet comes with the event above, which says whose it was
    if (/^Refused to apply a stylesheet/.test(t)) return;
    if (!snapping && /Content Security Policy|Refused to/i.test(t)) problems.push(`[${step}] ${t}`);
  });
  page.on("dialog", (d) => d.accept());
  await page.goto(base + "/");
  try {
    await page.getByRole("button", { name: "Create an account" }).or(page.getByTestId("unsupported")).waitFor({ timeout: 60_000 });
  } catch (e) {
    console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 600), "| problems:", problems);
    throw e;
  }
  if (await page.getByTestId("unsupported").isVisible()) {
    ok(/Software Update/.test(await page.getByTestId("unsupported").innerText()), "an old iOS: the app asks to update iOS");
    throw new Error(`this ${engine} has no X25519 in WebCrypto: the vault cannot run in it`);
  }
  ok(true, `the app's page starts in ${engine} under its own strict policy`);
  ok(await page.evaluate(() => isSecureContext), "the vault runs in a secure context");
  ok(/CAPSecurityiOS\//.test(await page.evaluate(() => navigator.userAgent)), "the page knows it is in the iOS app");
  await snap(`ios-${engine}-start.png`);

  // ---------- register, add an item ----------
  step = "register";
  const email = `ios-${Date.now()}@example.test`;
  const master = "ios app walnut ferry harbor 2026"; // no context words alone (#1467 refuses "<app> app master password")
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 120_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  step = "item";
  {
    // a new account is asked a few questions first (every answer is optional): skip them
    const skip = page.getByRole("button", { name: "Skip", exact: true });
    await skip.or(page.getByRole("button", { name: "New item" })).first().waitFor({ timeout: 30_000 }).catch(async (e) => {
      console.log("text:", (await page.locator("body").innerText().catch(() => "")).slice(0, 800));
      throw e;
    });
    if (await skip.isVisible()) await skip.click();
  }
  await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
  await page.getByLabel("Title").fill("iPhone Bank");
  await page.getByLabel("Username").fill("erin");
  await page.locator('input[name="item-password"]').fill("a-long-iphone-password");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 60_000 });
  ok(true, "register and save an item through the server");
  ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "the page fits the phone's width");
  await snap(`ios-${engine}-list.png`);
  step = "lang";
  await page.locator("footer.lang select").selectOption("ja");
  await page.getByText("すべてのフォルダ").first().waitFor({ state: "attached" });
  await sleep(300);
  await snap(`ios-${engine}-list-ja.png`);
  await page.locator("footer.lang select").selectOption("en");

  // ---------- #5169: a reload finds the vault open (the app no longer reloads it in the background);
  // the app's forced lock (?caplock=1: the security key was taken away and the page did not answer) closes it ----------
  step = "lock";
  ok(await page.evaluate(() => globalThis.capKeepOpen === true), "the page tells the app that it keeps the vault open (capKeepOpen)");
  ok(appOpen() && vaultStates.at(-1).until === null, `the page tells the app's capVaultState that the vault is open, with no lock time: ${JSON.stringify(vaultStates.at(-1))}`);
  await page.reload();
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 60_000 });
  ok(!(await page.getByLabel("Master password", { exact: true }).count()), "a reload finds the vault open");
  await page.goto(base + "/?caplock=1");
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  ok(!(await page.getByText("iPhone Bank").count()), "the app's forced lock closes the vault: the items are gone from the screen");
  ok(!new URL(page.url()).search, "the page takes ?caplock=1 out of its address");
  ok(!appOpen() && vaultStates.at(-1)?.open === false, "after the forced lock the page tells capVaultState that the vault is closed");
  const emailBox = page.getByLabel("Email");
  if (await emailBox.isVisible()) await emailBox.fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 120_000 });
  ok(true, "sign in again after the lock: the item comes back");
  for (let i = 0; i < 50 && !appOpen(); i++) await sleep(200);
  ok(appOpen(), "open again: capVaultState hears it");

  // ---------- #5218: the four-digit passcode in the iOS app (the same steps as apps/android/test/android.mjs) ----------
  step = "passcode";
  {
    const to = (path) =>
      page.evaluate((p) => {
        history.pushState(null, "", p);
        dispatchEvent(new PopStateEvent("popstate"));
      }, path);
    const masterBox = () => page.getByLabel("Master password", { exact: true });
    const pinBox = () => page.getByTestId("passcode");
    const bank = () => page.getByTestId("items").getByText("iPhone Bank");
    await to("/security/lock");
    await page.getByTestId("passcode-new").fill("2580");
    await page.getByTestId("passcode-again").fill("2580");
    await page.getByTestId("passcode-save").click();
    ok(await page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }).waitFor({ timeout: 60_000 }).then(() => true, () => false), "a passcode is set in the app (Security > Lock and passcode)");
    await to("/items");
    await bank().waitFor({ timeout: 60_000 });
    ok((await page.evaluate(() => globalThis.capLock())) === true, "the page's Lock locks the vault (capLock, what the app calls when the security key is taken away)");
    await pinBox().waitFor({ timeout: 30_000 });
    ok(!(await page.getByText("iPhone Bank").count()) && !(await masterBox().isVisible().catch(() => false)), "locked with a passcode: the app asks for 4 digits, not for the master password");
    ok(!appOpen(), "locked: capVaultState hears that the vault is closed");
    ok(await page.evaluate(() => globalThis.capKeepOpen !== true), "locked: the page no longer tells the app that the vault stays open");
    await snap(`ios-${engine}-locked-passcode.png`);
    // the app closed and opened again (the page is loaded anew)
    await page.goto(base + "/");
    ok(await pinBox().waitFor({ timeout: 60_000 }).then(() => true, () => false) && !(await page.getByText("iPhone Bank").count()), "started again after that lock: still locked, 4 digits are asked for");
    await pinBox().fill("2580");
    ok(await bank().waitFor({ timeout: 120_000 }).then(() => true, () => false), "the 4 digits open the vault");
    for (let i = 0; i < 50 && !appOpen(); i++) await sleep(200);
    ok(appOpen(), "opened with the 4 digits: capVaultState hears it");
    await page.goto(base + "/");
    ok(await bank().waitFor({ timeout: 60_000 }).then(() => true, () => false) && (await masterBox().count()) === 0 && (await pinBox().count()) === 0, "started again while open: the vault is open, with no master password and no passcode asked");
    // five wrong passcodes: only the master password is left
    for (let i = 0; i < 50 && !(await page.evaluate(() => globalThis.capKeepOpen === true)); i++) await sleep(200);
    await page.evaluate(() => globalThis.capLock());
    for (const left of [4, 3, 2]) {
      await pinBox().waitFor({ timeout: 30_000 });
      await pinBox().fill("1111");
      await page.getByText(`Wrong passcode. ${left} tries left.`).waitFor({ timeout: 30_000 });
    }
    await pinBox().fill("1111");
    await page.getByText("Wrong passcode. 1 try left, then the master password is needed.").waitFor({ timeout: 30_000 });
    await pinBox().fill("1111");
    await masterBox().waitFor({ timeout: 30_000 });
    ok((await pinBox().count()) === 0 && (await page.getByTestId("use-passcode").count()) === 0, "five wrong passcodes: the app asks for the master password and offers the passcode no more");
    if (await page.getByLabel("Email").isVisible()) await page.getByLabel("Email").fill(email);
    await masterBox().fill(master);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await bank().waitFor({ timeout: 120_000 });
    ok(true, "the master password opens the vault after that");
    for (let i = 0; i < 50 && !appOpen(); i++) await sleep(200);
  }

  // ---------- audit T-38: the AutoFill extension's picker (CredentialProviderViewController.swift) ----------
  // The extension opens the same page with CAPSecurityAutoFill in its user agent and gives it
  // capAutoFill: played here by a context of its own, answering the vault's top frame only (capKeys for the
  // device key is played below, once the vault has one: #1770).
  step = "autofill";
  const addLogin = async (title, url, user, pass) => {
    await page.getByRole("button", { name: "New item" }).click({ timeout: 30_000 });
    await page.getByLabel("Title").fill(title);
    await page.getByLabel("Username").fill(user);
    await page.locator('input[name="item-password"]').fill(pass);
    await page.getByLabel("Website").fill(url);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByTestId("items").getByText(title).waitFor({ timeout: 60_000 });
  };
  await addLogin("Example Main", "https://login.example.com/signin", "alice", "alice-secret-pass-1");
  await addLogin("Example Bare", "login.example.com", "bob", "bob-secret-pass-2");
  await addLogin("Other Site", "https://other.example.com/", "carol", "carol-secret-pass-3");
  await addLogin("Parent Domain", "https://example.com/", "dave", "dave-secret-pass-4");
  const fillCtx = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 2,
    isMobile: engine !== "firefox",
    hasTouch: true,
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/0.40.0 CAPSecurityAutoFill",
    locale: "en-US",
    serviceWorkers: "block",
  });
  try {
    await fillCtx.route(`${base}/**`, async (route) => {
      const req = route.request();
      if (req.isNavigationRequest() && !new URL(req.url()).pathname.startsWith("/api")) return route.fulfill({ status: 200, headers: headers(cspVault), body: vaultHtml });
      return route.continue();
    });
    const sent = [];
    let hostsAsked = ["login.example.com"];
    await fillCtx.exposeBinding("__capAutoFillNative", ({ frame, page: pg }, m) => {
      if (frame !== pg.mainFrame() || new URL(frame.url()).origin !== base) return { ok: false, error: "not the vault" };
      sent.push(m);
      if (m?.op === "context") return { ok: true, hosts: hostsAsked, match: "host" };
      if (m?.op === "pick") {
        let h = "";
        try {
          h = new URL(String(m.url).includes("://") ? m.url : `https://${m.url}`).hostname;
        } catch {}
        return hostsAsked.includes(h) ? { ok: true } : { ok: false, error: "this login is not for this site" };
      }
      if (m?.op === "cancel") return { ok: true };
      return { ok: false, error: "unknown operation" };
    });
    await fillCtx.addInitScript(() => {
      const capAutoFill = { postMessage: (m) => window.__capAutoFillNative(m) };
      window.webkit = { messageHandlers: { capAutoFill } };
    });
    const fp = await fillCtx.newPage();
    fp.on("pageerror", (e) => problems.push(`[autofill] ${e}`));
    const unlockFill = async () => {
      // nothing kept in this web view yet (or it was locked): the master password
      await fp.goto(base + "/?caplock=1");
      await fp.getByLabel("Master password", { exact: true }).waitFor({ timeout: 60_000 });
      if (await fp.getByLabel("Email").isVisible()) await fp.getByLabel("Email").fill(email);
      await fp.getByLabel("Master password", { exact: true }).fill(master);
      await fp.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
      await fp.getByTestId("autofill").waitFor({ timeout: 120_000 });
    };
    await unlockFill();
    const titles = (await fp.getByTestId("autofill-item").locator("strong").allTextContents()).sort();
    ok(JSON.stringify(titles) === JSON.stringify(["Example Bare", "Example Main"]), `autofill lists only the logins for exactly login.example.com: ${titles.join(", ")}`);
    ok(!(await fp.getByTestId("items").count()), "autofill shows the picker, not the item list");
    if (shots) await fp.screenshot({ path: join(shots, `ios-${engine}-autofill.png`) });
    sent.length = 0;
    await fp.getByTestId("autofill-item").filter({ hasText: "Example Main" }).click();
    await sleep(500);
    ok(
      sent.length === 1 && sent[0].op === "pick" && sent[0].username === "alice" && sent[0].password === "alice-secret-pass-1" && sent[0].url === "https://login.example.com/signin" && Object.keys(sent[0]).sort().join() === "op,password,url,username",
      `the tapped login alone goes to the extension with pick: ${JSON.stringify(sent.map((m) => ({ ...m, password: m.password ? "…" : undefined })))}`,
    );
    sent.length = 0;
    await fp.getByTestId("autofill-cancel").click();
    await sleep(300);
    ok(sent.length === 1 && sent[0].op === "cancel" && Object.keys(sent[0]).join() === "op", "Cancel sends cancel to the extension");
    const stored = await fp.evaluate(async () => {
      const ls = Object.keys(localStorage).map((k) => k + "=" + localStorage.getItem(k)).join("\n") + Object.keys(sessionStorage).map((k) => k + "=" + sessionStorage.getItem(k)).join("\n");
      const dbs = indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : [];
      return { ls, dbs };
    });
    ok(!/alice-secret|login\.example\.com|Example Main/.test(stored.ls), "the list is not written to localStorage or sessionStorage");
    ok(!stored.dbs.some((n) => /fill|item/i.test(String(n))), `no IndexedDB holds the list: ${stored.dbs.join(", ") || "none"}`);
    // #5218: the extension's web view keeps its storage. Opened again while the app's vault is open (what the
    // app wrote for capVaultState): the picker comes without the master password. The extension reads the
    // state first and loads "/" or "/?caplock=1" (CredentialProviderViewController.swift openVault).
    const openFill = () => fp.goto(base + (appOpen() ? "/" : "/?caplock=1"));
    ok(appOpen(), "the app's vault is open while the extension is asked again");
    await openFill();
    ok(await fp.getByTestId("autofill").waitFor({ timeout: 60_000 }).then(() => true, () => false) && (await fp.getByLabel("Master password", { exact: true }).count()) === 0, "the extension opened again while the app's vault is open: the picker, no master password asked");
    const again = (await fp.getByTestId("autofill-item").locator("strong").allTextContents()).sort();
    ok(JSON.stringify(again) === JSON.stringify(["Example Bare", "Example Main"]), `and it lists the same logins for the site: ${again.join(", ")}`);
    sent.length = 0;
    await fp.getByTestId("autofill-item").filter({ hasText: "Example Bare" }).click();
    await sleep(500);
    ok(sent.length === 1 && sent[0].op === "pick" && sent[0].username === "bob" && sent[0].password === "bob-secret-pass-2", "a login is handed over from it without the master password");
    // the app's vault is locked: the extension asks for the master password again
    await page.evaluate(() => globalThis.capLock());
    await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
    ok(!appOpen(), "the app's vault is locked: capVaultState hears it");
    await openFill();
    ok(await fp.getByLabel("Master password", { exact: true }).waitFor({ timeout: 60_000 }).then(() => true, () => false) && !(await fp.getByTestId("autofill").count()), "the extension opened after the app locked: it asks for the master password, the picker is not shown");
    ok(!new URL(fp.url()).search, "the extension's page takes ?caplock=1 out of its address");
    await fp.goto(base + "/");
    ok(await fp.getByLabel("Master password", { exact: true }).waitFor({ timeout: 60_000 }).then(() => true, () => false) && !(await fp.getByTestId("autofill").count()), "what the extension kept is gone with that lock: loaded without ?caplock=1 it still asks for the master password");
    if (await page.getByLabel("Email").isVisible()) await page.getByLabel("Email").fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 120_000 });
    for (let i = 0; i < 50 && !appOpen(); i++) await sleep(200);
    // a site with no login saved for it
    hostsAsked = ["nothing.example.org"];
    await unlockFill();
    ok((await fp.getByTestId("autofill-none").isVisible()) && !(await fp.getByTestId("autofill-item").count()), "no login for the site: the picker says so and lists nothing");
    await fp.locator("footer.lang select").selectOption("ja").catch(() => {});
    await fp.getByText("このサイトのログインはありません。").waitFor({ timeout: 5000 }).then(() => ok(true, "the picker is in Japanese too"), () => ok(false, "the picker is in Japanese too"));
    if (shots) await fp.screenshot({ path: join(shots, `ios-${engine}-autofill-none-ja.png`) });
  } finally {
    await fillCtx.close();
  }

  // ---------- audit T-38: the device key goes to the Keychain bridge, not the web view's storage ----------
  step = "device-key";
  const go = (path) =>
    page.evaluate((p) => {
      history.pushState(null, "", p);
      dispatchEvent(new PopStateEvent("popstate"));
    }, path);
  const inWebView = () =>
    page.evaluate(async () => {
      const ls = Object.keys(localStorage).filter((k) => k.startsWith("cap.dk:"));
      const idb = await new Promise((res) => {
        const r = indexedDB.open("cap-dk");
        r.onerror = () => res(0);
        r.onsuccess = () => {
          const db = r.result;
          if (!db.objectStoreNames.contains("keys")) return db.close(), res(0);
          const c = db.transaction("keys").objectStore("keys").count();
          c.onsuccess = () => (db.close(), res(c.result));
          c.onerror = () => (db.close(), res(0));
        };
      });
      return ls.length + idb;
    });
  await go("/security/device-key");
  const dks = page.getByTestId("device-key-section");
  await dks.getByLabel("Master password").fill(master);
  await dks.getByRole("button", { name: "Turn on the device key" }).click();
  const dk = (await dks.getByTestId("device-key").textContent({ timeout: 60_000 })).trim();
  ok(/^CAPK(-[A-Z2-7]{1,5}){6}$/.test(dk), "the device key is turned on in the iOS app");
  ok(keychain.get(email.toLowerCase()) === dk, "the device key is handed to the app's Keychain bridge");
  ok((await inWebView()) === 0, "the device key is not in the web view's localStorage or IndexedDB");
  await page.goto(base + "/?caplock=1");
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 30_000 });
  if (await page.getByLabel("Email").isVisible()) await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  await go("/");
  await page.getByTestId("items").getByText("iPhone Bank").waitFor({ timeout: 120_000 });
  ok(true, "sign in again with the device key read back from the Keychain bridge");

  // ---------- #1770: the AutoFill extension reads the same Keychain item (capKeys, get only) ----------
  // The extension and the app share one keychain access group (AutoFill.entitlements, App.entitlements),
  // and the extension gives its page a capKeys that answers get only. A vault with a device key then
  // opens in the extension with the master password alone; without capKeys it asks for the device key.
  step = "autofill-device-key";
  const fillWith = async (withKeys) => {
    const c = await browser.newContext({
      viewport: { width: 390, height: 844 },
      deviceScaleFactor: 2,
      isMobile: engine !== "firefox",
      hasTouch: true,
      userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/0.40.0 CAPSecurityAutoFill",
      locale: "en-US",
      serviceWorkers: "block",
    });
    await c.route(`${base}/**`, async (route) => {
      const req = route.request();
      if (req.isNavigationRequest() && !new URL(req.url()).pathname.startsWith("/api")) return route.fulfill({ status: 200, headers: headers(cspVault), body: vaultHtml });
      return route.continue();
    });
    await c.exposeBinding("__capAutoFillNative", ({ frame, page: pg }, m) => {
      if (frame !== pg.mainFrame() || new URL(frame.url()).origin !== base) return { ok: false, error: "not the vault" };
      if (m?.op === "context") return { ok: true, hosts: ["login.example.com"], match: "host" };
      return { ok: true };
    });
    const keyOps = [];
    // the extension's bridge (DeviceKeyBridge with allowed: [.get]): reads the app's item, never writes
    await c.exposeBinding("__capKeysNative", ({ frame, page: pg }, m) => {
      if (frame !== pg.mainFrame() || new URL(frame.url()).origin !== base) return { ok: false, error: "not the vault" };
      keyOps.push(m?.op);
      if (m?.op !== "get") return { ok: false, error: "not allowed here" };
      return { ok: true, key: keychain.get(String(m?.email ?? "").trim().toLowerCase()) ?? "" };
    });
    await c.addInitScript((keys) => {
      const handlers = { capAutoFill: { postMessage: (m) => window.__capAutoFillNative(m) } };
      if (keys) handlers.capKeys = { postMessage: (m) => window.__capKeysNative(m) };
      window.webkit = { messageHandlers: handlers };
    }, withKeys);
    const p = await c.newPage();
    p.on("pageerror", (e) => problems.push(`[autofill-dk] ${e}`));
    await p.goto(base + "/");
    await p.getByLabel("Master password", { exact: true }).waitFor({ timeout: 60_000 });
    if (await p.getByLabel("Email").isVisible()) await p.getByLabel("Email").fill(email);
    await p.getByLabel("Master password", { exact: true }).fill(master);
    await p.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    const got = await Promise.race([
      p.getByTestId("autofill").waitFor({ timeout: 120_000 }).then(() => "autofill"),
      p.getByLabel("Device key").waitFor({ timeout: 120_000 }).then(() => "device-key"),
    ]).catch(() => "nothing");
    return { c, p, got, keyOps };
  };
  {
    const without = await fillWith(false);
    ok(without.got === "device-key", `without capKeys the extension's page asks for the device key (${without.got})`);
    await without.c.close();
    const withKeys = await fillWith(true);
    ok(withKeys.got === "autofill", `with capKeys the vault with a device key opens to the picker without asking for it (${withKeys.got})`);
    ok(withKeys.keyOps.length > 0 && withKeys.keyOps.every((o) => o === "get"), `the extension's page only reads the device key: ${withKeys.keyOps.join(", ")}`);
    if (shots) await withKeys.p.screenshot({ path: join(shots, `ios-${engine}-autofill-devicekey.png`) });
    await withKeys.c.close();
  }

  ok(!asked.length, `the server is never asked for the vault's code${asked.length ? ": " + asked.join(" ") : ""}`);
  ok(!problems.length, `no errors and nothing blocked by the policy${problems.length ? ": " + problems.join(" | ") : ""}`);
} finally {
  await browser.close();
  child.kill();
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
