// #2175: "save this login?" with the real built extension in Chromium and a real
// vault (a local `wrangler dev` of apps/server; the account must exist):
//
//   CAP_E2E_SERVER=http://localhost:8787 CAP_E2E_EMAIL=… CAP_E2E_PASSWORD=… \
//   node scripts/build.mjs && node test/save-offer-ext-browser.mjs [screenshot-dir]
//
// Checks: a script of the page cannot make an offer (untrusted submit); a sign-in
// the person sends puts "+" on the toolbar button of that tab and the question at
// the top of the popup, with the username but no password; "Save" adds the login
// to the vault; signing in again with the same password asks nothing; a new
// password offers "Update" and replaces it; "Never for this site" stops asking;
// a frame of another site cannot offer; the setting off stops it.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import WebSocket from "ws";

const SERVER = process.env.CAP_E2E_SERVER;
const EMAIL = process.env.CAP_E2E_EMAIL;
const PASSWORD = process.env.CAP_E2E_PASSWORD;
if (!SERVER || !EMAIL || !PASSWORD) {
  console.log("skipped: set CAP_E2E_SERVER, CAP_E2E_EMAIL and CAP_E2E_PASSWORD (a local test vault)");
  process.exit(0);
}
const shots = process.argv[2] ?? null;
if (shots) mkdirSync(shots, { recursive: true });

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};

const core = await build({ stdin: { contents: 'export { CapClient } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { CapClient } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);
const client = new CapClient(SERVER);
await client.login(EMAIL, PASSWORD);
const A = 9311;
const B = 9312;
const SITE = `http://localhost:${A}`;
const vaultLogins = async () => (await client.sync({})).items.filter((i) => !i.deleted && i.body?.url === SITE);

// the site: a sign-in form that goes to /welcome; the other site's frame inside it
const form = (h) => `<form action="/welcome" method="get"><h2>${h}</h2><input type=email name=email autocomplete=username style="width:260px;padding:8px">
<input type=password name=pw autocomplete=current-password style="width:260px;padding:8px"><button id=go>Sign in</button></form>`;
const pageA = `<!doctype html><meta charset=utf-8><body style="font-family:sans-serif">${form("Shop")}<iframe id=cross src="http://127.0.0.1:${B}/" style="width:360px;height:200px"></iframe>
<script>window.fake = () => { document.querySelector("[name=email]").value = "fake@example.test"; document.querySelector("[name=pw]").value = "fake-pass"; document.forms[0].dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); };</script>`;
const serve = (port, routes) =>
  new Promise((res) => {
    const s = createServer((q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(routes[q.url.split("?")[0]] ?? routes["/"])));
    s.listen(port, "127.0.0.1", () => res(s));
  });
const sa = await serve(A, { "/": pageA, "/welcome": "<!doctype html><meta charset=utf-8><h1>Welcome</h1>" });
const sb = await serve(B, { "/": `<!doctype html><meta charset=utf-8><body>${form("Other site")}`, "/welcome": "<!doctype html><h1>Other</h1>" });

const ext = mkdtempSync(join(tmpdir(), "cap-ext-"));
cpSync(join(here, "..", "dist", "chrome"), ext, { recursive: true });
const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
m.host_permissions = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(m));
const profile = mkdtempSync(join(tmpdir(), "cap-save-"));
const DEBUG = 9334;
const ctx = await chromium.launchPersistentContext(profile, {
  headless: true,
  channel: "chromium",
  args: [`--remote-debugging-port=${DEBUG}`, `--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  viewport: { width: 1280, height: 800 },
});

async function inPopup(expr) {
  for (let i = 0; i < 20; i++) {
    const t = (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json()).find((x) => x.url.endsWith("/popup.html"));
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
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("no popup");
}
/** Opens the popup for the page's tab and returns the question's text ("" = none). */
async function popupOffer(sw, page, shot) {
  await page.bringToFront();
  await sw.evaluate(() => chrome.action.openPopup());
  const text = await inPopup(`(async () => {
    for (let i = 0; i < 50 && !document.querySelector("header"); i++) await new Promise((r) => setTimeout(r, 100));
    await new Promise((r) => setTimeout(r, 300));
    const s = document.querySelector("[data-testid=save-offer]");
    return s ? s.innerText : "";
  })()`);
  if (shots && shot) {
    // the popup is not a Playwright page: capture it through the debugging port
    const t = (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json()).find((x) => x.url.endsWith("/popup.html"));
    if (t) {
      const ws = new WebSocket(t.webSocketDebuggerUrl);
      await new Promise((r) => ws.on("open", r));
      const out = await new Promise((r) => {
        ws.on("message", (d) => r(JSON.parse(String(d))));
        ws.send(JSON.stringify({ id: 1, method: "Page.captureScreenshot", params: { format: "png" } }));
      });
      ws.close();
      if (out.result?.data) writeFileSync(join(shots, shot), Buffer.from(out.result.data, "base64"));
    }
  }
  return text;
}
/**
 * #2190: the registered scripts once they settle. The background registers the script at start-up and on each
 * setting change through several awaits (syncInlineScript), so reading right away races it: wait (10 s at most)
 * until `want(list)` holds, then return the list as it is.
 */
async function registeredWhen(sw, want) {
  let reg = [];
  for (const end = Date.now() + 10_000; Date.now() < end; await new Promise((r) => setTimeout(r, 100))) {
    reg = await sw.evaluate(() => chrome.scripting.getRegisteredContentScripts());
    if (want(reg)) break;
  }
  return reg;
}
const click = (testid) => inPopup(`(async () => { const b = document.querySelector("[data-testid=${testid}]"); if (!b) return false; b.click(); await new Promise((r) => setTimeout(r, 1500)); return true; })()`);
const closePopup = () => inPopup("window.close()").catch(() => {});
const badge = (sw, tabId) => sw.evaluate((id) => chrome.action.getBadgeText({ tabId: id }), tabId);
const tabIdOf = (sw, url) => sw.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => t.url?.startsWith(u))?.id, url);

async function signIn(page, email, pw) {
  await page.goto(`${SITE}/`);
  await page.waitForTimeout(1200);
  await page.fill("[name=email]", email);
  await page.fill("[name=pw]", pw);
  await page.click("#go");
  await page.waitForURL(/\/welcome/);
  await page.waitForTimeout(800);
}

try {
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15_000 });
  await sw.evaluate(([server, email]) => chrome.storage.local.set({ server, email }), [SERVER, EMAIL]);
  // the sign-in report comes from the registered inline.js: no page before it is registered (#2190)
  ok((await registeredWhen(sw, (r) => r.length === 1)).length === 1, "the sign-in script is registered for the granted origins");
  // start clean: no login of the test site
  for (const it of await vaultLogins()) await client.deleteItem?.(it.id, it.revision).catch(() => {});

  const page = await ctx.newPage();
  await sw.evaluate(() => chrome.action.openPopup());
  const unlocked = await inPopup(`(async () => {
    for (let i = 0; i < 40 && !document.querySelector("input[type=password]"); i++) await new Promise((r) => setTimeout(r, 100));
    const pw = document.querySelector("input[type=password]");
    pw.value = ${JSON.stringify(PASSWORD)};
    pw.dispatchEvent(new Event("input", { bubbles: true }));
    pw.form.requestSubmit();
    for (let i = 0; i < 300; i++) {
      if (!document.querySelector("input[type=password][name=password]")) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return document.body.innerText;
  })()`);
  ok(unlocked === true, `unlocked in the popup (${unlocked === true ? "ok" : unlocked})`);
  await closePopup();

  // a page script cannot make an offer
  await page.goto(`${SITE}/`);
  await page.waitForTimeout(1200);
  await page.evaluate(() => window.fake());
  await page.waitForTimeout(600);
  const tab = await tabIdOf(sw, SITE);
  ok((await badge(sw, tab)) === "", "a submit the page's script fakes offers nothing");

  // a frame of another site cannot offer
  const cross = page.frames().find((f) => f.url().startsWith(`http://127.0.0.1:${B}/`));
  await cross.fill("[name=email]", "frame@example.test");
  await cross.fill("[name=pw]", "frame-pass");
  await cross.click("#go");
  await page.waitForTimeout(800);
  ok((await badge(sw, tab)) === "", "a sign-in inside a frame of another site offers nothing");

  // the person signs in: "+" and the question
  await signIn(page, "carol@example.test", "first-pass-1");
  ok((await badge(sw, tab)) === "+", "1. after the sign-in, the toolbar button shows +");
  let q = await popupOffer(sw, page, "1-offer-popup.png");
  ok(q.includes("Save this login?") && q.includes("carol@example.test") && !q.includes("first-pass-1"), `1. the popup asks to save, with the username and without the password (${JSON.stringify(q)})`);
  await click("save-offer-save");
  await closePopup();
  let saved = await vaultLogins();
  ok(saved.length === 1 && saved[0].body.username === "carol@example.test" && saved[0].body.password === "first-pass-1", "2. Save puts the login in the vault (encrypted, read back with the account key)");
  ok((await badge(sw, tab)) === "", "the + goes once answered");

  // the same password again: nothing to ask
  await signIn(page, "carol@example.test", "first-pass-1");
  ok((await badge(sw, tab)) === "", "3. signing in again with the saved password asks nothing");

  // a new password: Update
  await signIn(page, "carol@example.test", "second-pass-2");
  q = await popupOffer(sw, page, "2-update-popup.png");
  ok(q.includes("Update the saved password?"), "4. a new password for the same username offers Update");
  await click("save-offer-save");
  await closePopup();
  saved = await vaultLogins();
  ok(saved.length === 1 && saved[0].body.password === "second-pass-2", "4. Update replaces the password of the same item (no duplicate)");

  // never for this site
  await signIn(page, "dave@example.test", "dave-pass");
  await popupOffer(sw, page);
  await click("save-offer-never");
  await closePopup();
  await signIn(page, "erin@example.test", "erin-pass");
  ok((await badge(sw, tab)) === "", "5. after Never for this site, it does not ask there again");
  ok((await vaultLogins()).length === 1, "5. Never and the later sign-ins saved nothing");
  await sw.evaluate(() => chrome.storage.local.remove("askSaveNever"));

  // phone width of the popup is fixed by the browser; the page at phone width still offers
  await page.setViewportSize({ width: 390, height: 844 });
  await signIn(page, "frank@example.test", "frank-pass");
  ok((await badge(sw, tab)) === "+", "phone-width page: the sign-in still offers");
  q = await popupOffer(sw, page);
  await click("save-offer-later");
  await closePopup();
  ok((await vaultLogins()).length === 1, "Not now saves nothing");

  // the setting off
  await sw.evaluate(() => chrome.storage.local.set({ askSave: false, inlineIcons: false }));
  ok((await registeredWhen(sw, (r) => r.length === 0)).length === 0, "6. with both settings off the script is unregistered");
  await sw.evaluate(() => chrome.storage.local.set({ askSave: false, inlineIcons: true }));
  await registeredWhen(sw, (r) => r.length === 1);
  await signIn(page, "gina@example.test", "gina-pass");
  ok((await badge(sw, tab)) === "", "6. with the save setting off, a sign-in offers nothing");
  await sw.evaluate(() => chrome.storage.local.remove(["askSave", "inlineIcons"]));
} finally {
  await ctx.close();
  sa.close();
  sb.close();
  rmSync(profile, { recursive: true, force: true });
  rmSync(ext, { recursive: true, force: true });
}
console.log(failures ? `${failures} failure(s)` : "save offer: all passed");
process.exit(failures ? 1 : 0);
