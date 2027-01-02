// #3396: the vault's own passkey opens the extension, with the real built extension in Chromium, a virtual
// authenticator with PRF, and a real vault (a local `wrangler dev` of apps/server with SIGNUP open):
//
//   node test/unlock-passkey-browser.mjs --id        # prints the id of the copy this test loads
//   (apps/server) wrangler dev … --var SIGNUP:open --var EXTENSION_ORIGINS:chrome-extension://<that id>
//   CAP_E2E_SERVER=http://localhost:8797 node scripts/build.mjs && node test/unlock-passkey-browser.mjs [screenshot-dir]
//
// Checks: the locked popup offers "Unlock with a passkey" next to the master password; it opens a small window
// of the extension; with the vault's passkey there the vault opens, the window closes and the tab is in front
// again; the icon in the site's login field then lists the logins and fills one; the request of the sign-in
// carries no PRF output; the master password still opens the vault as before.
//
// The server accepts an extension's origin only for the ids it lists, so the copy is loaded from a fixed path
// (the id of an unpacked extension is made from its path). The passkey is made in the unlock window itself
// (its virtual authenticator holds it) and registered through the vault's own origin, as the vault's page would.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import WebSocket from "ws";

const here = dirname(fileURLToPath(import.meta.url));
const ext = join(tmpdir(), "cap-ext-unlock-passkey-e2e");
/** Chrome's id of an unpacked extension: the first 32 hex digits of SHA-256(path), 0-f written as a-p. */
const EXT_ID = [...createHash("sha256").update(ext).digest("hex").slice(0, 32)].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
if (process.argv.includes("--id")) {
  console.log(EXT_ID);
  process.exit(0);
}
const SERVER = process.env.CAP_E2E_SERVER;
if (!SERVER) {
  console.log(`skipped: set CAP_E2E_SERVER (a local test vault started with --var SIGNUP:open --var EXTENSION_ORIGINS:chrome-extension://${EXT_ID})`);
  process.exit(0);
}
const shots = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : null;
if (shots) mkdirSync(shots, { recursive: true });
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- the vault: a new account with two logins for the test site ----
const core = await build({ stdin: { contents: 'export { CapClient, newId, toB64url, fromB64url } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { CapClient, newId, toB64url, fromB64url } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);
const EMAIL = `unlock-pk-${Date.now()}@example.test`;
const PASSWORD = "unlock passkey e2e master password";
const A = 9311;
const owner = new CapClient(SERVER);
await owner.register(EMAIL, PASSWORD);
await owner.login(EMAIL, PASSWORD);
for (const [title, username, password] of [["Local test", "alice@example.test", "site-pass-ONE"], ["Local test (work)", "bob@example.test", "site-pass-TWO"]])
  await owner.putItem(newId(), 0, { title, url: `http://localhost:${A}`, username, password });

const site = createServer((_q, r) => {
  r.writeHead(200, { "content-type": "text/html" });
  r.end(`<!doctype html><meta charset=utf-8><body style="font-family:sans-serif"><form><h2>Sign in</h2>
<input type=email name=email autocomplete=username style="width:260px;padding:8px">
<input type=password name=pw autocomplete=current-password style="width:260px;padding:8px"><button>Sign in</button></form>`);
});
await new Promise((res) => site.listen(A, "127.0.0.1", res));

// ---- the extension at a fixed path (its id is listed by the server), with the website access granted ----
rmSync(ext, { recursive: true, force: true });
cpSync(join(here, "..", "dist", "chrome"), ext, { recursive: true });
const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
m.host_permissions = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(m));
const profile = mkdtempSync(join(tmpdir(), "cap-unl-"));
const DEBUG = 9343;
const ctx = await chromium.launchPersistentContext(profile, {
  headless: true,
  channel: "chromium",
  args: [`--remote-debugging-port=${DEBUG}`, `--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  viewport: { width: 1280, height: 800 },
});
const targets = async () => (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json();

/** Runs `expr` in the real popup (Playwright does not list popups, so through the debugging port). */
async function inPopup(expr) {
  for (let i = 0; i < 20; i++) {
    const t = (await targets()).find((x) => x.url.endsWith("/popup.html"));
    if (t) {
      const ws = new WebSocket(t.webSocketDebuggerUrl);
      await new Promise((r) => ws.on("open", r));
      const out = await new Promise((r) => {
        ws.on("message", (d) => r(JSON.parse(String(d))));
        ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { expression: expr, awaitPromise: true, returnByValue: true } }));
      });
      ws.close();
      return out.result?.result?.value;
    }
    await sleep(250);
  }
  throw new Error("no popup");
}
const popupOpen = async () => (await targets()).some((x) => x.url.endsWith("/popup.html"));
const hosts = (f) => f.evaluate(() => [...document.documentElement.children].filter((e) => e.tagName === "DIV").map((d) => d.getBoundingClientRect().toJSON()));
const values = (f) => f.evaluate(() => [document.querySelector("[name=email]").value, document.querySelector("[name=pw]").value]);

try {
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15_000 });
  ok(sw.url().startsWith(`chrome-extension://${EXT_ID}/`), `the copy has the id the server lists (${EXT_ID})`);
  await sw.evaluate(([server, email]) => chrome.storage.local.set({ server, email }), [SERVER, EMAIL]);

  // what the background sends to the server (the request bodies), read from the service worker's own network log
  const sent = [];
  const swTarget = (await targets()).find((x) => x.type === "service_worker" && x.url.includes(EXT_ID));
  const net = new WebSocket(swTarget.webSocketDebuggerUrl);
  await new Promise((r) => net.on("open", r));
  net.on("message", (d) => {
    const j = JSON.parse(String(d));
    if (j.method === "Network.requestWillBeSent") sent.push({ url: j.params.request.url, body: j.params.request.postData ?? "" });
  });
  net.send(JSON.stringify({ id: 1, method: "Network.enable", params: {} }));

  // ---- locked: the icon in the site's field, a click, "Unlock" ----
  const page = await ctx.newPage();
  await page.goto(`http://localhost:${A}/`);
  for (let i = 0; i < 40 && (await hosts(page)).length < 2; i++) await sleep(250);
  let hs = await hosts(page);
  ok(hs.length === 2, `locked: the icon is in the login fields (${hs.length})`);
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await sleep(700);
  hs = await hosts(page);
  ok(hs.length === 3, "locked: a click on the icon opens the small box (Unlock)");
  if (shots) await page.screenshot({ path: join(shots, "1-locked-icon.png") });
  // the "Unlock" row is the last line of the box; it opens the toolbar popup
  if (hs[2]) await page.mouse.click(hs[2].x + 40, hs[2].y + hs[2].height - 14);
  await sleep(800);
  const byIcon = await popupOpen();
  if (!byIcon) await sw.evaluate(() => chrome.action.openPopup()); // headless Chromium may not open the popup from a page's click
  console.log(`note  the popup opened ${byIcon ? "from the icon's Unlock row" : "through chrome.action.openPopup (the Unlock row did not open it in this headless run)"}`);

  // ---- the locked popup: master password and "Unlock with a passkey" ----
  const locked = await inPopup(`(async () => {
    for (let i = 0; i < 40 && !document.querySelector("[data-testid=locked-passkey]"); i++) await new Promise((r) => setTimeout(r, 100));
    const pk = document.querySelector("[data-testid=locked-passkey]");
    return { pw: !!document.querySelector("input[type=password][name=password]"), pk: !!pk && !pk.hidden, text: pk?.textContent ?? "" };
  })()`);
  ok(locked.pw && locked.pk, `the locked popup has the master password field and the passkey button (“${locked.text}”)`);
  const opening = ctx.waitForEvent("page", { timeout: 15_000 });
  await inPopup(`document.querySelector("[data-testid=locked-passkey]").click()`);
  const win = await opening;
  await win.waitForLoadState("domcontentloaded");
  ok(win.url().startsWith(`chrome-extension://${EXT_ID}/unlock.html#`), "the passkey button opens the extension's own small window (unlock.html)");
  await sleep(500);
  ok(!(await popupOpen()), "the toolbar popup closed itself");

  // ---- a virtual authenticator with PRF in that window; the first try (no passkey yet) says so and offers to try again ----
  const cdp = await ctx.newCDPSession(win);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await win.reload();
  await win.waitForSelector("[data-testid=unlock-status].bad", { timeout: 20_000 });
  const first = await win.evaluate(() => ({ status: document.querySelector("[data-testid=unlock-status]").textContent, again: !document.querySelector("[data-testid=unlock-passkey]").disabled, pw: !!document.querySelector("input[type=password]") }));
  ok(first.again && !first.pw && first.status.length > 10, `without a passkey the window says why and can try again (“${first.status}”)`);
  if (shots) await win.screenshot({ path: join(shots, "2-unlock-window-no-passkey.png") });

  // ---- the vault's passkey: made by this authenticator, registered through the vault's own origin ----
  const reg = await owner.passkeyRegistrationOptions(EMAIL, PASSWORD);
  const made = await win.evaluate(async ([o, salt]) => {
    const buf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const cred = await navigator.credentials.create({ publicKey: { rp: o.rp, user: { id: buf(o.user.id), name: o.user.name, displayName: o.user.name }, challenge: buf(o.challenge), pubKeyCredParams: o.pubKeyCredParams,
      authenticatorSelection: { userVerification: "required", residentKey: "discouraged" }, attestation: "none", extensions: { prf: { eval: { first: buf(salt) } } } } });
    let prf = cred.getClientExtensionResults().prf?.results?.first;
    if (!prf) {
      const again = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: o.rp.id, userVerification: "required", allowCredentials: [{ type: "public-key", id: cred.rawId }],
        extensions: { prf: { evalByCredential: { [cred.id]: { first: buf(salt) } } } } } });
      prf = again.getClientExtensionResults().prf?.results?.first;
    }
    return { id: cred.id, rawId: b64(cred.rawId), attestationObject: b64(cred.response.attestationObject), prf: prf ? b64(prf) : null, origin: JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON)).origin };
  }, [reg.options, reg.prf_salts[""]]);
  ok(made.origin === `chrome-extension://${EXT_ID}` && !!made.prf, "the browser lets the extension's page use a passkey of the vault's host, with PRF, and names the extension's origin");
  // the vault's page would send this from the vault's origin; the extension's origin adds no passkey (server test)
  // (a local `wrangler dev` answers as the host of its route: the relying party is then that host over https)
  const rpId = reg.options.rp.id;
  const vaultOrigin = rpId === new URL(SERVER).hostname ? new URL(SERVER).origin : `https://${rpId}`;
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: reg.options.challenge, origin: vaultOrigin, crossOrigin: false }));
  await owner.addPasskey(reg.challenge_id, { id: made.id, rawId: made.rawId, type: "public-key", response: { clientDataJSON: toB64url(clientData), attestationObject: made.attestationObject, transports: ["internal"] }, clientExtensionResults: {} }, fromB64url(made.prf));
  ok((await owner.listPasskeys()).passkeys.length === 1, "the passkey is on the account");

  // ---- "Unlock with a passkey": the vault opens, the window closes, the tab is back in front ----
  const before = sent.length;
  const closed = win.waitForEvent("close", { timeout: 30_000 });
  await win.click("[data-testid=unlock-passkey]");
  await closed;
  ok(true, "the unlock window closed itself after the passkey");
  await sleep(500);
  const front = await sw.evaluate(async () => (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0]?.url ?? "");
  ok(front.startsWith(`http://localhost:${A}/`), `the tab the person came from is in front again (${front})`);
  const login = sent.slice(before).find((x) => x.url.endsWith("/api/passkey/login"));
  const std = Buffer.from(fromB64url(made.prf)).toString("base64");
  ok(!!login && login.body.includes('"credential"') && !/prf/i.test(login.body) && !login.body.includes(made.prf) && !login.body.includes(std), "4. the sign-in's request carries the assertion and no PRF output");
  ok(!sent.some((x) => x.body.includes(made.prf) || x.body.includes(std)), "4. no request of the extension carries the PRF output");

  // ---- 1. the icon now lists the logins; picking one fills it ----
  await page.bringToFront();
  await page.reload();
  for (let i = 0; i < 40 && (await hosts(page)).length < 2; i++) await sleep(250);
  hs = await hosts(page);
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await sleep(900);
  hs = await hosts(page);
  const box = hs[2];
  ok(hs.length === 3 && box && box.height > 60, `1. opened with the passkey alone: a click on the icon lists the logins (${box ? Math.round(box.height) : 0}px)`);
  if (shots) await page.screenshot({ path: join(shots, "3-list-after-passkey.png") });
  if (box) await page.mouse.click(box.x + 40, box.y + 50);
  await sleep(1500);
  const v = await values(page);
  ok((v[0] === "bob@example.test" && v[1] === "site-pass-TWO") || (v[0] === "alice@example.test" && v[1] === "site-pass-ONE"), `1. picking one fills its ID and password (${v[0]})`);

  // ---- 2. the master password opens it as before ----
  await sw.evaluate(() => chrome.action.openPopup());
  const relocked = await inPopup(`(async () => {
    for (let i = 0; i < 40 && !document.querySelector("header button"); i++) await new Promise((r) => setTimeout(r, 100));
    document.querySelector("header button").click();
    for (let i = 0; i < 40 && !document.querySelector("input[type=password][name=password]"); i++) await new Promise((r) => setTimeout(r, 100));
    return !!document.querySelector("input[type=password][name=password]") && !document.querySelector("[data-testid=locked-passkey]").hidden;
  })()`);
  ok(relocked === true, "locked again: the master password field and the passkey button are back");
  const byPassword = await inPopup(`(async () => {
    const pw = document.querySelector("input[type=password][name=password]");
    pw.value = ${JSON.stringify(PASSWORD)};
    pw.dispatchEvent(new Event("input", { bubbles: true }));
    pw.form.requestSubmit();
    for (let i = 0; i < 300; i++) {
      if (!document.querySelector("input[type=password][name=password]")) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return document.body.innerText;
  })()`);
  ok(byPassword === true, `2. the master password opens the vault as before (${byPassword === true ? "ok" : "still locked after 30 s"})`);
  net.close();
} catch (e) {
  ok(false, `the run threw: ${e?.stack ?? e}`);
} finally {
  await ctx.close().catch(() => {});
  site.close();
  rmSync(profile, { recursive: true, force: true });
  rmSync(ext, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
