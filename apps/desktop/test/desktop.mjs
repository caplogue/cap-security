// End-to-end check of the desktop app (v0.33): the real Electron app against the
// real Worker (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && npm run e2e -w @cap/desktop [-- --shots DIR]
//
// Checks: the vault's code comes from inside the app (not the server); register,
// add an item, it is saved on the server; locking the computer wipes the keys;
// the window never leaves the vault's origin and opens no second window; a
// changed file inside the app stops it from starting.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes , createHash} from "node:crypto";
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const electronPath = require("electron");

const here = dirname(fileURLToPath(import.meta.url));
const appDir = join(here, "..");
const serverDir = join(appDir, "..", "server");
const wrangler = join(appDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const persist = mkdtempSync(join(tmpdir(), "cap-desk-e2e-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`,
    "--show-interactive-dev-session=false", "--enable-containers=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let wlog = "";
child.stdout.on("data", (d) => (wlog += d));
child.stderr.on("data", (d) => (wlog += d));
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${wlog}`);
  await new Promise((r) => setTimeout(r, 500));
}

const ctl = join(persist, "ctl.txt");
writeFileSync(ctl, "");
const appEnv = { ...process.env, CAP_VAULT_ORIGIN: base, CAP_DESKTOP_LOG: "1", CAP_DESKTOP_TEST: "1", CAP_DESKTOP_CTL: ctl };
delete appEnv.ELECTRON_RUN_AS_NODE;
const cdpPort = 24100 + Math.floor(Math.random() * 1000);

// Playwright's _electron cannot drive an ESM main on this Electron, so the test talks to the
// window over the DevTools protocol and to the main process through a control file and stdout.
let out = "";
// its own data folder: the test neither touches the installed app's files nor is turned away by its single-instance lock
const userData = `--user-data-dir=${join(persist, "ud")}`;
const proc = spawn(electronPath, [appDir, userData, `--remote-debugging-port=${cdpPort}`, "--lang=en-US"], { env: appEnv, stdio: ["ignore", "pipe", "pipe"] });
proc.stdout.on("data", (d) => (out += d));
proc.stderr.on("data", (d) => (out += d));
const send = (line) => appendFileSync(ctl, line + "\n");
const report = async () => {
  const mark = out.length;
  send("report");
  for (let i = 0; i < 50; i++) {
    const m = /\[cap-desktop\] report (\{.*\})/.exec(out.slice(mark));
    if (m) return JSON.parse(m[1]);
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("no report from the app");
};

// the page the failure report reads (what the window showed when a step timed out)
let shown = null;
try {
  let browser;
  for (const deadline = Date.now() + 60_000; ; ) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
      break;
    } catch (e) {
      if (Date.now() > deadline || proc.exitCode !== null) throw new Error(`the app did not open its window:\n${out}`);
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  const ctx = browser.contexts()[0];
  let page = ctx.pages().find((p) => p.url().startsWith(base));
  for (let i = 0; !page && i < 100; i++) {
    await new Promise((r) => setTimeout(r, 200));
    page = ctx.pages().find((p) => p.url().startsWith(base));
  }
  if (!page) throw new Error(`no vault page: ${ctx.pages().map((p) => p.url())}
${out}`);
  const problems = [];
  shown = { page, problems };
  page.on("pageerror", (e) => problems.push(String(e)));
  page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
  page.on("dialog", (d) => d.accept());
  try {
    await page.getByRole("button", { name: "Create an account" }).waitFor({ timeout: 30_000 });
  } catch (e) {
    if (shots) await page.screenshot({ path: join(shots, "desktop-fail.png") }).catch(() => {});
    console.log("url:", page.url(), "\ntext:", (await page.locator("body").innerText().catch(() => "")).slice(0, 600), "\nproblems:", problems, "\napp:", out.slice(-1500));
    throw e;
  }

  // ---------- the code comes from inside the app ----------
  const before = wlog.length;
  await page.reload();
  await page.getByRole("button", { name: "Create an account" }).waitFor();
  await new Promise((r) => setTimeout(r, 500));
  ok(/bundle \/app\.js/.test(out) && /bundle \/\n/.test(out), "index.html and app.js are answered from inside the app");
  ok(!/GET \/app\.js|GET \/ 200|GET \/\s/.test(wlog.slice(before)), "the server is not asked for the vault's code");
  const prefs = await report();
  ok(String(prefs.title).includes("CAP SECURITY"), `the window is titled CAP SECURITY (${prefs.title})`);
  ok(prefs.sandbox === true && prefs.contextIsolation === true && prefs.nodeIntegration === false, "the window is sandboxed with no Node.js");
  // screen capture by other apps is blocked (Windows and macOS; Linux has no such switch)
  if (process.platform !== "linux") ok(prefs.contentProtected === true, "other apps cannot capture the window (content protection)");
  ok((await page.evaluate(() => typeof globalThis.require + typeof globalThis.process)) === "undefinedundefined", "the page has no require and no process");
  ok(!(await page.evaluate(async () => (await navigator.serviceWorker?.getRegistrations())?.length ?? 0)), "no service worker runs in the app");
  ok(await page.evaluate(() => document.documentElement.classList.contains("desktop")), "the page knows it is in the desktop app (html.desktop)");
  if (shots) await page.screenshot({ path: join(shots, "desktop-start.png") });

  // ---------- register, add an item ----------
  const email = `desk-${Date.now()}@example.test`;
  const master = "desktop app walnut ferry harbor 2026"; // no context words alone (#1467 refuses "<app> app master password")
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
  // the welcome questions (hosted edition), when shown
  await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill("Desktop Bank");
  await page.getByLabel("Username").fill("carol");
  await page.locator('input[name="item-password"]').fill("a-long-desktop-password");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor();
  ok(true, "register and save an item through the server");
  // the side menu stays (#1434): the list runs from the menu's right edge (0 when the menu is folded away)
  // to the window's right edge (clientWidth: inside the page's scroll bar)
  const fillOf = () => page.evaluate(() => {
    const r = document.querySelector(".card.wide")?.getBoundingClientRect();
    const s = document.querySelector(".side")?.getBoundingClientRect();
    const side = s && s.right > 1 ? s.right : 0;
    return r ? { left: Math.round(r.left - side), right: Math.round(document.documentElement.clientWidth - r.right), side: Math.round(side) } : null;
  });
  const fill = await fillOf();
  ok(fill !== null && Math.abs(fill.left) < 2 && fill.right < 2 && fill.side > 0, `the item list fills the window from the side menu to the edge (${JSON.stringify(fill)})`);
  if (shots) {
    await page.screenshot({ path: join(shots, "desktop-pc.png") });
    await page.locator("footer.lang select").selectOption("ja");
    await page.getByText("すべてのフォルダ").first().waitFor({ state: "attached" });
    await page.screenshot({ path: join(shots, "desktop-pc-ja.png") });
    send("size 390 760");
    await new Promise((r) => setTimeout(r, 400));
    const narrow = await fillOf();
    ok(narrow !== null && narrow.side === 0 && Math.abs(narrow.left) < 2 && narrow.right < 2, `a narrow window folds the menu away and the list fills it (${JSON.stringify(narrow)})`);
    await page.screenshot({ path: join(shots, "desktop-narrow-ja.png") });
    await page.locator("footer.lang select").selectOption("en");
    await page.getByRole("button", { name: "New item" }).waitFor();
    await page.screenshot({ path: join(shots, "desktop-narrow.png") });
    send("size 1100 780");
  }

  // ---------- the window stays on the vault ----------
  await page.evaluate(() => window.open("https://example.com/", "_blank"));
  await new Promise((r) => setTimeout(r, 500));
  ok((await report()).windows === 1, "window.open opens no second app window");
  ok(/external https:\/\/example\.com\//.test(out), "an outside link goes to the system browser, not the app");
  await page.evaluate(() => {
    const a = document.createElement("a");
    a.href = "https://example.com/elsewhere";
    document.body.append(a);
    a.click();
  });
  await new Promise((r) => setTimeout(r, 800));
  ok(new URL(page.url()).origin === base && /external https:\/\/example\.com\/elsewhere/.test(out), "a link to another site does not leave the vault's page");
  ok(await page.getByTestId("items").getByText("Desktop Bank").isVisible(), "the vault is still open after the blocked link");

  // ---------- locking the computer locks the vault ----------
  send("lock");
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 20_000 });
  ok(!(await page.getByText("Desktop Bank").count()), "locking the computer reloads the window: the items are gone from the screen");
  ok(/lock test/.test(out), "the lock was logged");

  // sign in again: the item comes back from the server
  const emailBox = page.getByLabel("Email");
  if (await emailBox.isVisible()) await emailBox.fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 60_000 });
  ok(true, "sign in again after the lock: the item comes back");

  // ---------- Windows Hello / Touch ID: a passkey on this computer opens the vault (v0.36) ----------
  // A virtual authenticator stands in for Windows Hello (internal transport, user verification, PRF):
  // the test never brings up the computer's real Windows Security window.
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });
  const { authenticatorId: helloId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  ok(await page.evaluate(() => PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()), "the app can use the computer's own authenticator (Windows Hello)");
  // Security is a folding group in the side menu (Security › Passkeys), as in apps/web/test/e2e.mjs go()
  if (await page.locator("#navtg").isVisible()) await page.locator("#navtg").click();
  const fold = page.locator("aside.side details.fold").filter({ has: page.locator("summary .lb", { hasText: /^Security$/ }) });
  if (!(await fold.evaluate((d) => d.open))) await fold.locator("summary").click();
  await fold.getByRole("link", { name: "Passkeys", exact: true }).click();
  // adding a passkey asks for the master password again (audit T-04), as in apps/web/test/e2e.mjs
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByTestId("passkeys").getByText("Passkey added").waitFor({ timeout: 30_000 });
  ok(true, "a passkey with PRF is added from inside the app");
  // back to the items: a lock reload keeps the page it was on (#494172b)
  if (await page.locator("#navtg").isVisible()) await page.locator("#navtg").click();
  await page.locator("aside.side").getByRole("link", { name: "Items", exact: true }).click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor();
  send("lock");
  // (after a lock by the page itself, #5169, the lock screen says "Unlock with a passkey")
  const helloBtn = page.getByRole("button", { name: /^(Sign in|Unlock) with a passkey$/ });
  await helloBtn.waitFor({ timeout: 20_000 });
  if (shots) await page.screenshot({ path: join(shots, "desktop-hello-locked.png") });
  ok((await page.getByLabel("Email").inputValue()) === email.toLowerCase(), "after the lock the app remembers the email: one click opens the vault");
  await helloBtn.click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 30_000 });
  ok(true, "after the lock, the passkey (Windows Hello) opens the vault without the master password");

  // ---------- #1658: pulling the YubiKey out locks the vault ----------
  // the test feeds the USB device list through the control file ("usb 1050" = a Yubico key is plugged in)
  const pause = (ms) => new Promise((r) => setTimeout(r, ms));
  send("usb 1050");
  await pause(300);
  ok((await report()).keyArmed === false, "opened with Windows Hello, the key watch is not armed");
  send("usb none");
  await pause(2500);
  ok(await page.getByTestId("items").getByText("Desktop Bank").isVisible(), "opened with Windows Hello, pulling a key out does not lock the vault");
  const toPasskeys = async () => {
    if (await page.locator("#navtg").isVisible()) await page.locator("#navtg").click();
    const f = page.locator("aside.side details.fold").filter({ has: page.locator("summary .lb", { hasText: /^Security$/ }) });
    if (!(await f.evaluate((d) => d.open))) await f.locator("summary").click();
    await f.getByRole("link", { name: "Passkeys", exact: true }).click();
  };
  const toItems = async () => {
    if (await page.locator("#navtg").isVisible()) await page.locator("#navtg").click();
    await page.locator("aside.side").getByRole("link", { name: "Items", exact: true }).click();
    await page.getByTestId("items").getByText("Desktop Bank").waitFor();
  };
  await toPasskeys();
  const pullBox = page.locator('input[name="key-pull-lock"]');
  await pullBox.waitFor({ timeout: 10_000 });
  ok(await pullBox.isChecked(), "the Passkeys page has the switch \"Lock the vault when the security key is pulled out\", on by default (desktop app)");
  if (shots) await page.getByTestId("key-pull").screenshot({ path: join(shots, "desktop-key-pull.png") }).catch(() => {});
  // a USB security key with PRF stands in for the YubiKey (the passkey answers as "cross-platform")
  await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: helloId });
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });
  send("usb 046d 1050");
  await page.locator('input[name="passkey-master"]').fill(master);
  await page.getByRole("button", { name: "Add a security key (YubiKey)" }).click();
  await page.getByTestId("unlock-keys").getByText("Security key added").waitFor({ timeout: 30_000 });
  await toItems();
  send("lock");
  await helloBtn.waitFor({ timeout: 20_000 });
  await helloBtn.click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 30_000 });
  await pause(300);
  ok((await report()).keyArmed === true, "opened with the security key, the app watches the USB key");
  send("usb 046d");
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 20_000 });
  ok(!(await page.getByText("Desktop Bank").count()) && /lock security key removed/.test(out), "pulling the key out (a fake detach) locks the vault");
  ok((await report()).keyArmed === false, "and the watch is off again until the next key unlock");
  // with the switch off, a key unlock does not arm it
  send("usb 1050");
  await helloBtn.click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 30_000 });
  await toPasskeys();
  await pullBox.setChecked(false);
  await pause(300);
  ok((await report()).keyArmed === false, "turning the switch off stops the watch");
  await toItems();
  send("lock");
  await helloBtn.waitFor({ timeout: 20_000 });
  await helloBtn.click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 30_000 });
  send("usb none");
  await pause(2500);
  ok(await page.getByTestId("items").getByText("Desktop Bank").isVisible() && (await report()).keyArmed === false, "with the switch off, pulling the key out leaves the vault open");

  // ---------- Windows passkey provider (#1672): the request the plugin exe sends over the pipe ----------
  const cdh = createHash("sha256").update("e2e client data").digest("base64url");
  const answers = () => [...out.matchAll(/passkey-answer (\{.*\})/g)].map((m) => JSON.parse(m[1]));
  const nAnswers = answers().length;
  send("passkey " + JSON.stringify({ v: 1, op: "create", rpId: "webauthn.io", rpName: "webauthn.io", userId: Buffer.from("e2e-user").toString("base64url"), userName: "e2e-alice", userDisplayName: "Alice", clientDataHash: cdh, algs: [-7], exclude: [], caller: "msedge.exe" }));
  await page.getByTestId("passkey-save").waitFor({ timeout: 20_000 });
  ok((await page.getByTestId("passkey-site").innerText()) === "webauthn.io" && /msedge\.exe/.test(await page.getByTestId("passkey-from").innerText()), "a Windows passkey request opens the vault at /passkey with the site and the asking app");
  await page.getByTestId("passkey-save").click();
  for (let i = 0; i < 60 && answers().length === nAnswers; i++) await pause(500);
  const made = answers().at(-1);
  ok(made?.ok === true && made.credentialId && Buffer.from(made.authenticatorData, "base64url").length > 37, "saving it answers Windows with a new credential (authenticator data with the key)");
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });
  send("passkey " + JSON.stringify({ v: 1, op: "get", rpId: "webauthn.io", clientDataHash: cdh, allow: [], caller: "msedge.exe" }));
  await page.getByTestId("passkey-item").first().waitFor({ timeout: 20_000 });
  await page.getByTestId("passkey-item").first().click();
  for (let i = 0; i < 60 && answers().length === nAnswers + 1; i++) await pause(500);
  const got = answers().at(-1);
  ok(got?.ok === true && got.credentialId === made.credentialId && got.userName === "e2e-alice" && got.signature, "the saved passkey signs in: picking it answers Windows with a signature");
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });
  ok(true, "after answering, the window goes back to the open vault");
  // Windows handles one passkey request at a time: a request that finds the vault locked is given back before the
  // vault asks for its own key, and the page says to choose the passkey again
  {
    send("lock");
    await helloBtn.waitFor({ timeout: 20_000 });
    const n = answers().length;
    send("passkey " + JSON.stringify({ v: 1, op: "get", rpId: "webauthn.io", clientDataHash: cdh, allow: [], caller: "chrome.exe" }));
    await pause(1500);
    ok(answers().length === n && (await helloBtn.isVisible()), "a request that finds the vault locked waits at the lock screen");
    await helloBtn.click();
    await page.getByTestId("passkey-again").waitFor({ timeout: 30_000 });
    const a = answers().at(-1);
    ok(answers().length === n + 1 && a?.ok === false && a.error === "NotAllowedError", "opening with a key gives the site's request back to Windows first, then the vault opens and says to choose the passkey again");
    await page.getByTestId("passkey-again-ok").click();
    await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });
    send("passkey " + JSON.stringify({ v: 1, op: "get", rpId: "webauthn.io", clientDataHash: cdh, allow: [], caller: "chrome.exe" }));
    await page.getByTestId("passkey-item").first().click({ timeout: 20_000 });
    for (let i = 0; i < 60 && answers().length === n + 1; i++) await pause(500);
    ok(answers().at(-1)?.ok === true, "the second choice signs in with the open vault");
    await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });
  }

  // ---------- #2531: a request in the same moment as the lock reload, and while the page is still starting ----------
  const createReq = (user) => JSON.stringify({ v: 1, op: "create", rpId: "webauthn.io", rpName: "webauthn.io", userId: Buffer.from(user).toString("base64url"), userName: user, userDisplayName: user, clientDataHash: cdh, algs: [-7], exclude: [], caller: "chrome.exe" });
  const cancelled = async (n) => {
    await page.getByTestId("passkey-cancel").click();
    for (let i = 0; i < 40 && answers().length === n; i++) await pause(250);
    return answers().at(-1);
  };
  // opened with the master password: a key would need Windows, which is busy with this very request (see above)
  const byMaster = async () => {
    const mail = page.getByLabel("Email");
    if ((await mail.count()) && (await mail.isVisible()) && !(await mail.inputValue())) await mail.fill(email);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
  };
  let n = answers().length;
  send("lockpasskey " + createReq("e2e-lock"));
  await helloBtn.waitFor({ timeout: 20_000 });
  await byMaster();
  await page.getByTestId("passkey-save").waitFor({ timeout: 30_000 });
  ok((await page.getByTestId("passkey-site").innerText()) === "webauthn.io" && /chrome\.exe/.test(await page.getByTestId("passkey-from").innerText()), "a request that comes with the lock reload: after the unlock the passkey screen opens (the address /passkey is set again on the new page)");
  let a = await cancelled(n);
  ok(a?.ok === false && a.error === "NotAllowedError", "and cancelling it answers Windows");
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });

  n = answers().length;
  send("stall on");
  const t0 = Date.now();
  send("lockpasskey " + createReq("e2e-stall"));
  await helloBtn.waitFor({ timeout: 30_000 });
  const waited = Date.now() - t0;
  ok(/health stalled/.test(out) && waited < 20_000, `the server's health answer never comes back: the page still draws the sign-in after ${Math.round(waited / 1000)} s instead of staying on "Loading…"`);
  send("stall off");
  await byMaster();
  await page.getByTestId("passkey-save").waitFor({ timeout: 30_000 });
  ok(true, "and the waiting passkey request opens after the unlock");
  a = await cancelled(n);
  ok(a?.ok === false, "cancelled again");
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });

  // ---------- #2536: the lock reload that hangs (the PC going into standby) is loaded anew when the screen is unlocked ----------
  // Since #3349 the page draws without waiting for /api/health, so a stalled health answer no longer leaves it on
  // "Loading…": the test puts the loaded page back into that state itself.
  send("lock");
  await helloBtn.waitFor({ timeout: 5_000 });
  await page.evaluate(() => document.getElementById("app").replaceChildren(Object.assign(document.createElement("p"), { textContent: "Loading…" })));
  // (a page that started less than 3 s ago is still starting: the unlock leaves it alone)
  await pause(3500);
  const loading = await page.evaluate(() => document.getElementById("app")?.textContent?.trim());
  ok(loading === "Loading…", `a lock reload left on "Loading…": the page shows "${loading}"`);
  const t1 = Date.now();
  send("unlock");
  await helloBtn.waitFor({ timeout: 5_000 });
  ok(/page stuck loading unlock-screen reload/.test(out) && Date.now() - t1 < 5_000, `unlocking the screen loads the stuck page anew: the sign-in is drawn ${((Date.now() - t1) / 1000).toFixed(1)} s later (not after the 25 s watch)`);
  ok(/start auth \d+ms/.test(out.slice(out.lastIndexOf("unlock-screen reload"))), "and each start-up step is logged (app.js, health, browser checked, auth)");
  for (let i = 0; i < 3; i++) {
    const t = Date.now();
    send("lock");
    await pause(300);
    await helloBtn.waitFor({ timeout: 5_000 });
    ok(Date.now() - t < 5_000, `lock ${i + 1}: the unlock screen is back in ${((Date.now() - t) / 1000).toFixed(1)} s`);
  }
  ok(!/page stuck loading (reload|gave up)/.test(out.slice(out.lastIndexOf("unlock-screen reload") + 30)), "no stuck page after those locks");
  await helloBtn.click();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 20_000 });

  // #3220: the watch's restart step never touches an open vault
  const watchAt = out.length;
  send("watch");
  await pause(2000);
  ok(!/app restart|page stuck loading/.test(out.slice(watchAt)) && (await page.getByTestId("items").getByText("Desktop Bank").isVisible()) && proc.exitCode === null, "with the vault open the stuck watch neither reloads nor restarts the app");

  // ---------- tray, start at sign-in, shortcut (v0.35) ----------
  let r = await report();
  ok(r.tray === true && r.trayLabels.includes("Quit CAP SECURITY") && r.trayLabels.includes("Lock now"), `the app sits in the tray with its menu (${r.trayLabels.join(" / ")})`);
  // the installed app, when it runs on the tester's computer, holds the shortcut already (one owner per shortcut on Windows)
  let installed = false;
  if (process.platform === "win32") {
    try {
      installed = /CAP SECURITY\.exe/i.test(execFileSync("tasklist", ["/FI", "IMAGENAME eq CAP SECURITY.exe", "/NH"], { encoding: "latin1", windowsHide: true }));
    } catch {}
  }
  if (installed && r.shortcut !== true) console.log("SKIP  Ctrl+Alt+K: the installed CAP SECURITY is running and holds the shortcut");
  else ok(r.shortcut === true, "Ctrl+Alt+K is registered to open the window");
  ok(r.login === false, "it does not start with the computer until asked");
  send("login on");
  await new Promise((r) => setTimeout(r, 300));
  ok((await report()).login === true && /open at login true/.test(out), "the tray menu turns on starting at sign-in");
  send("login off");
  await new Promise((r) => setTimeout(r, 300));
  ok((await report()).login === false, "and off again");
  send("close");
  await new Promise((r) => setTimeout(r, 1500));
  r = await report();
  // #5169: the vault stays open on this device: a closed window, the screen lock and sleep do not lock it
  ok(r.visible === false && r.windows === 1 && /lock window closed \(the vault stays open\)/.test(out), "closing the window hides it to the tray; the vault stays open");
  send("show");
  await new Promise((r) => setTimeout(r, 1000));
  ok((await report()).visible === true && (await page.getByTestId("items").getByText("Desktop Bank").isVisible()), "it comes back from the tray open");
  send("oslock");
  await new Promise((r) => setTimeout(r, 1500));
  ok(/lock lock-screen \(the vault stays open\)/.test(out) && (await page.getByTestId("items").getByText("Desktop Bank").isVisible()), "locking the computer's screen leaves the vault open");
  // a restart of the page (as after the app is started again) finds the vault open, with no sign-in
  await page.reload();
  await page.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 30_000 });
  ok((await page.getByLabel("Master password", { exact: true }).count()) === 0, "loaded anew, the vault opens from the session kept on this device");
  // "Lock now" in the tray: the page locks itself (no passcode on this device: the master password opens it)
  send("traylock");
  await page.getByLabel("Master password", { exact: true }).waitFor({ timeout: 20_000 });
  ok(!(await page.getByText("Desktop Bank").count()) && /lock tray \(by the page\)/.test(out), "the tray's Lock now locks the vault");
  await page.reload();
  await page.getByLabel("Email").waitFor({ timeout: 20_000 });
  ok(!(await page.getByText("Desktop Bank").count()), "after that lock, loading the page anew asks to sign in");
  // ---------- #5216: the four-digit passcode; the Windows passkey request with no master password ----------
  const items = () => page.getByTestId("items").getByText("Desktop Bank");
  const masterBox = () => page.getByLabel("Master password", { exact: true });
  const pinBox = () => page.getByTestId("passcode");
  // #5435: the session is kept a moment after the list is drawn ("cap.quick"): wait for it before the page is left
  const kept = () => page.waitForFunction(() => localStorage.getItem("cap.quick") === "1", null, { timeout: 60_000 });
  const signIn = async () => {
    const mail = page.getByLabel("Email");
    if ((await mail.count()) && (await mail.isVisible()) && !(await mail.inputValue())) await mail.fill(email);
    await masterBox().fill(master);
    await page.getByRole("button", { name: /^(Sign in|Unlock)$/ }).click();
    await items().waitFor({ timeout: 60_000 });
    await kept();
  };
  const setPasscode = async (digits) => {
    await page.goto(base + "/security/lock");
    await page.getByTestId("passcode-new").fill(digits);
    await page.getByTestId("passcode-again").fill(digits);
    await page.getByTestId("passcode-save").click();
    await page.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }).waitFor({ timeout: 30_000 });
    await page.goto(base + "/");
    await items().waitFor({ timeout: 60_000 });
  };
  const typePin = async (digits) => {
    await pinBox().waitFor({ timeout: 20_000 });
    await pinBox().fill(digits);
  };
  await signIn();
  await setPasscode("2580");
  ok(true, "a passcode is set in the app (Security > Lock and passcode)");
  send("oslock");
  await pause(1500);
  ok(await items().isVisible(), "with a passcode set, the computer's screen lock still leaves the vault open");
  send("traylock");
  await pinBox().waitFor({ timeout: 20_000 });
  ok(!(await page.getByText("Desktop Bank").count()) && !(await masterBox().isVisible().catch(() => false)), "Lock now with a passcode: the app asks for 4 digits, not for the master password");
  await page.reload();
  await pinBox().waitFor({ timeout: 60_000 });
  ok(!(await page.getByText("Desktop Bank").count()), "loaded anew, the vault is still locked and asks for 4 digits");
  await typePin("2580");
  await items().waitFor({ timeout: 60_000 });
  ok(true, "the 4 digits open the vault");
  // the page was loaded anew and opened with 4 digits: no master password was typed in its lifetime
  {
    const before = answers().length;
    send("passkey " + JSON.stringify({ v: 1, op: "get", rpId: "webauthn.io", clientDataHash: cdh, allow: [], caller: "msedge.exe" }));
    await page.getByTestId("passkey-item").first().waitFor({ timeout: 20_000 });
    ok((await masterBox().count()) === 0, "a Windows passkey request with the vault open: the list of passkeys comes with no master password asked");
    await page.getByTestId("passkey-item").first().click();
    for (let i = 0; i < 60 && answers().length === before; i++) await pause(500);
    const a = answers().at(-1);
    ok(answers().length === before + 1 && a?.ok === true && a.userName === "e2e-alice" && !!a.signature, "and picking one answers Windows with the user name and a signature");
    await items().waitFor({ timeout: 20_000 });
  }
  // five wrong passcodes: only the master password is left
  await kept();
  // (the server's answers to the wrong tries, 403 and at last 410, are logged by the page as failed requests)
  const quiet = problems.length;
  send("traylock");
  for (const left of [4, 3, 2]) {
    await typePin("1111");
    await page.getByText(`Wrong passcode. ${left} tries left.`).waitFor({ timeout: 20_000 });
  }
  await typePin("1111");
  await page.getByText("Wrong passcode. 1 try left, then the master password is needed.").waitFor({ timeout: 20_000 });
  await typePin("1111");
  await masterBox().waitFor({ timeout: 20_000 });
  {
    const wrong = problems.splice(quiet);
    ok(wrong.length === 5 && wrong.every((p) => /status of (403|410)/.test(p)), `the five wrong tries are refused by the server and nothing else went wrong (${wrong.join(" | ")})`);
  }
  ok((await pinBox().count()) === 0 && (await page.getByTestId("use-passcode").count()) === 0, "five wrong passcodes: the app asks for the master password and offers the passcode no more");
  await page.reload();
  await masterBox().waitFor({ timeout: 60_000 });
  ok((await pinBox().count()) === 0 && !(await page.getByText("Desktop Bank").count()), "loaded anew after that: still the master password only");
  await signIn();
  await setPasscode("1357");
  await kept();
  const bad = problems.filter((p) => !/status of 40[14]/.test(p));
  ok(bad.length === 0, `no page errors (${bad.join(" | ")})`);
  await browser.close().catch(() => {});
  send("quit");
  const quitCode = await new Promise((res) => {
    if (proc.exitCode !== null) return res(proc.exitCode);
    const t = setTimeout(() => res("timeout"), 15_000);
    proc.on("exit", (c) => {
      clearTimeout(t);
      res(c);
    });
  });
  ok(quitCode === 0, `Quit in the tray menu ends the app (exit ${quitCode})`);

  // ---------- #5216: the app started again finds the vault open; locked before it was closed, 4 digits open it ----------
  {
    const start = async (n) => {
      const ctlN = join(persist, `ctl-again${n}.txt`);
      writeFileSync(ctlN, "");
      const portN = cdpPort + 10 + n;
      let o = "";
      const p = spawn(electronPath, [appDir, userData, `--remote-debugging-port=${portN}`, "--lang=en-US"], { env: { ...appEnv, CAP_DESKTOP_CTL: ctlN }, stdio: ["ignore", "pipe", "pipe"] });
      p.stdout.on("data", (d) => (o += d));
      p.stderr.on("data", (d) => (o += d));
      let b = null;
      for (const deadline = Date.now() + 60_000; !b; ) {
        b = await chromium.connectOverCDP(`http://127.0.0.1:${portN}`).catch(() => null);
        if (!b && (Date.now() > deadline || p.exitCode !== null)) throw new Error(`the app did not start again:\n${o}`);
        if (!b) await pause(500);
      }
      let pg = null;
      for (let i = 0; !pg && i < 100; i++) {
        pg = b.contexts()[0].pages().find((x) => x.url().startsWith(base));
        if (!pg) await pause(200);
      }
      if (!pg) throw new Error(`no vault page after the restart:\n${o}`);
      pg.on("dialog", (d) => d.accept());
      shown = { page: pg, problems: [] };
      const quitApp = async () => {
        await b.close().catch(() => {});
        appendFileSync(ctlN, "quit\n");
        return new Promise((res) => {
          if (p.exitCode !== null) return res(p.exitCode);
          const t = setTimeout(() => {
            p.kill();
            res("timeout");
          }, 15_000);
          p.on("exit", (c) => {
            clearTimeout(t);
            res(c);
          });
        });
      };
      return { pg, send: (line) => appendFileSync(ctlN, line + "\n"), log: () => o, quitApp };
    };
    let a = await start(1);
    const open1 = await a.pg.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 60_000 }).then(() => true, () => false);
    ok(open1 && (await a.pg.getByLabel("Master password", { exact: true }).count()) === 0 && (await a.pg.getByTestId("passcode").count()) === 0, "the app started again: the vault is open, with no master password and no passcode asked");
    a.send("traylock");
    await a.pg.getByTestId("passcode").waitFor({ timeout: 20_000 });
    ok((await a.quitApp()) === 0, "locked with Lock now, the app is quit");
    a = await start(2);
    const locked2 = await a.pg.getByTestId("passcode").waitFor({ timeout: 60_000 }).then(() => true, () => false);
    ok(locked2 && !(await a.pg.getByText("Desktop Bank").count()), "started again after that lock: still locked, 4 digits are asked for");
    await a.pg.getByTestId("passcode").fill("1357");
    ok(await a.pg.getByTestId("items").getByText("Desktop Bank").waitFor({ timeout: 60_000 }).then(() => true, () => false), "and the 4 digits open the vault");
    // leave nothing kept on this data folder: the blocks below expect the sign-in screen
    await a.pg.goto(base + "/security/lock");
    await a.pg.getByTestId("passcode-remove").click();
    await a.pg.getByTestId("passcode-saved").filter({ hasText: "removed" }).waitFor({ timeout: 30_000 });
    a.send("traylock");
    await a.pg.getByLabel("Master password", { exact: true }).waitFor({ timeout: 20_000 });
    ok(/lock tray \(by the page\)/.test(a.log()), "the passcode removed, Lock now asks for the master password again (nothing is kept)");
    ok((await a.quitApp()) === 0, "the app quits");
  }

  // ---------- started by the computer at sign-in: stays in the tray ----------
  {
    const ctl2 = join(persist, "ctl2.txt");
    writeFileSync(ctl2, "");
    let o2 = "";
    const p2 = spawn(electronPath, [appDir, userData, "--hidden"], { env: { ...appEnv, CAP_DESKTOP_CTL: ctl2 }, stdio: ["ignore", "pipe", "pipe"] });
    p2.stdout.on("data", (d) => (o2 += d));
    p2.stderr.on("data", (d) => (o2 += d));
    for (let i = 0; i < 150 && !/ready/.test(o2); i++) await new Promise((r) => setTimeout(r, 200));
    await new Promise((r) => setTimeout(r, 1000));
    appendFileSync(ctl2, "report\n");
    let rep2 = null;
    for (let i = 0; i < 50 && !rep2; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const m = /\[cap-desktop\] report (\{.*\})/.exec(o2);
      if (m) rep2 = JSON.parse(m[1]);
    }
    ok(rep2 !== null && rep2.visible === false && rep2.tray === true && /started hidden/.test(o2), "started with --hidden it waits in the tray with no window shown");
    appendFileSync(ctl2, "quit\n");
    const c2 = await new Promise((res) => {
      const t = setTimeout(() => {
        p2.kill();
        res("timeout");
      }, 15_000);
      p2.on("exit", (c) => {
        clearTimeout(t);
        res(c);
      });
    });
    ok(c2 === 0, `and quits from the tray (exit ${c2})`);
  }

  // ---------- #3220: app.js never comes back, 3 reloads do not help: the whole app is started again ----------
  {
    const ctl3 = join(persist, "ctl3.txt");
    writeFileSync(ctl3, "");
    const port3 = cdpPort + 1;
    const log3 = () => readFileSync(join(persist, "ud", "passkey.log"), "utf8");
    const from = log3().length;
    let o3 = "";
    const p3 = spawn(electronPath, [appDir, userData, `--remote-debugging-port=${port3}`, "--lang=en-US"], { env: { ...appEnv, CAP_DESKTOP_CTL: ctl3, CAP_STUCK_MS: "2000" }, stdio: ["ignore", "pipe", "pipe"] });
    p3.stdout.on("data", (d) => (o3 += d));
    p3.stderr.on("data", (d) => (o3 += d));
    const until = async (cond, ms) => {
      for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 250))) if (cond()) return true;
      return false;
    };
    await until(() => /start auth/.test(log3().slice(from)), 30_000);
    appendFileSync(ctl3, "stallappjs on\n");
    await new Promise((r) => setTimeout(r, 300));
    const at = log3().length;
    appendFileSync(ctl3, "lockpasskey " + createReq("e2e-restart") + "\n");
    const gone = await until(() => p3.exitCode !== null, 90_000);
    const l = log3().slice(at);
    ok(gone && /page stuck loading reload app\.js asked=yes answered=no ran=no/.test(l) && (l.match(/page stuck loading reload app\.js /g) || []).length === 3 && /app restart 1 within 1h .*app\.js asked=(yes|no) answered=no ran=no/.test(l), "app.js never comes back: after 3 reloads the app restarts itself, and the log says what became of app.js");
    ok(/passkey answer create NotAllowedError app restarting/.test(l) && /passkey-answer \{[^\n]*"ok":false/.test(o3), "the passkey request waiting at that time is answered with a failure");
    const back = await until(() => /app restart[\s\S]*start auth/.test(log3().slice(at)), 40_000);
    let drawn = false;
    if (back) {
      const b3 = await chromium.connectOverCDP(`http://127.0.0.1:${port3}`);
      const pg = b3.contexts()[0].pages().find((x) => x.url().startsWith(base));
      drawn = !!pg && (await pg.getByLabel("Master password", { exact: true }).waitFor({ timeout: 20_000 }).then(() => true, () => false));
      await b3.close().catch(() => {});
    }
    ok(back && drawn, "and the new process draws the sign-in screen");
    appendFileSync(ctl3, "quit\n");
    await new Promise((r) => setTimeout(r, 3000));
  }

  // ---------- a changed file inside the app stops it ----------
  const appJs = join(appDir, "web", "app.js");
  const orig = readFileSync(appJs);
  writeFileSync(appJs, Buffer.concat([orig, Buffer.from("\n// changed")]));
  try {
    const p = spawn(electronPath, [appDir, userData], { env: appEnv, stdio: ["ignore", "pipe", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    const code = await new Promise((r) => {
      const t = setTimeout(() => {
        p.kill();
        r("timeout");
      }, 20_000);
      p.on("exit", (c) => {
        clearTimeout(t);
        r(c);
      });
    });
    ok(code === 3 && /was changed: app\.js/.test(err), `a changed app.js stops the app (exit ${code})`);
  } finally {
    writeFileSync(appJs, orig);
  }
} catch (e) {
  if (shown) {
    if (shots) await shown.page.screenshot({ path: join(shots, "desktop-fail.png") }).catch(() => {});
    console.log("url:", shown.page.url(), "\ntext:", (await shown.page.locator("body").innerText().catch(() => "")).slice(0, 800), "\nproblems:", shown.problems, "\napp:", out.slice(-1500));
  }
  throw e;
} finally {
  if (proc.exitCode === null) proc.kill();
  child.kill();
}
console.log(failures ? `\n${failures} FAILED` : "\nall passed");
process.exit(failures ? 1 : 0);
