// #5169: the vault that stays open, the four-digit passcode and the fill without a press, with the real built
// extension in Chromium and a real vault (a local `wrangler dev` of apps/server). The account must be one made
// for this test alone (its vault gets three logins and must hold no other login for localhost / 127.0.0.1):
//
//   node scripts/build.mjs && node test/with-local-vault.mjs test/quick-lock-ext-browser.mjs
//   (or by hand: CAP_E2E_SERVER=http://localhost:8787 CAP_E2E_EMAIL=… CAP_E2E_PASSWORD=… node test/quick-lock-ext-browser.mjs [screenshot-dir])
//
// Checks:
//   - a site with one saved login: its sign-in page is filled when it opens, with no press at all (the page counts
//     the real presses: 0) and without moving the focus; what is typed there already is never replaced
//   - a site with several: nothing until one was picked from the icon's list; from then on that one
//   - nothing into an iframe of another site, a sign-up page, a change-of-password page, a locked vault, or
//     with the setting off (the real checkbox of the options page)
//   - the browser closed and started again with the same profile: open, no password asked
//   - "Lock" → the four digits open it (seconds measured); a wrong try says how many are left; the fifth wrong
//     one leaves the master password only, also after the popup is opened again
//   - locked with a passcode, the browser started again: the four digits are still what it asks for
//   - "Lock after 5 minutes" chosen on the options page: the vault locks at the next look once five minutes
//     passed. Five real minutes are not waited for: the clock of the extension's background (Date.now) is
//     moved forward; the alarm, the lock and the passcode screen after it are the real ones. With "Never" (the
//     default) a day moved forward locks nothing. (The same two cases with a faked alarm: test/quick-lock.test.ts.)
//
// The browser's "allow access to websites" dialog cannot be clicked headless, so the copy loaded here declares
// the same origins the options page asks for as granted.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import WebSocket from "ws";
/** A value as a JavaScript literal safe to put inside code run in the page (also escapes < > and the line separators). */
const jsLit = (v) => JSON.stringify(v).replace(/[<>\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

const SERVER = process.env.CAP_E2E_SERVER;
const EMAIL = process.env.CAP_E2E_EMAIL;
const PASSWORD = process.env.CAP_E2E_PASSWORD;
if (!SERVER || !EMAIL || !PASSWORD) {
  console.log("skipped: set CAP_E2E_SERVER, CAP_E2E_EMAIL and CAP_E2E_PASSWORD (a local test vault), or run it through test/with-local-vault.mjs");
  process.exit(0);
}
if (!/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(SERVER)) {
  console.log(`refused: ${SERVER} is not a vault on this machine (the test locks the account's passcode out)`);
  process.exit(1);
}
const shots = process.argv[2] ?? null;
if (shots) mkdirSync(shots, { recursive: true });

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};
const note = (m) => console.log(`INFO  ${m}`);
const secs = (ms) => `${(ms / 1000).toFixed(2)} s`;

// ---- the vault: one login for site ONE (127.0.0.1), two for site TWO (localhost) ----
const P1 = 9321;
const P2 = 9322;
const ONE = `http://127.0.0.1:${P1}`;
const TWO = `http://localhost:${P2}`;
const SOLO = ["carol@example.test", "solo-pass-ONE"];
const PAIR = { "alice@example.test": "pair-pass-A", "bob@example.test": "pair-pass-B" };
const core = await build({ stdin: { contents: 'export { CapClient, newId } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { CapClient, newId } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);
{
  const client = new CapClient(SERVER);
  await client.login(EMAIL, PASSWORD);
  const have = (await client.sync({})).items.filter((i) => !i.deleted && i.body);
  const wanted = [
    ["Solo", ONE, ...SOLO],
    ["Pair (home)", TWO, "alice@example.test", PAIR["alice@example.test"]],
    ["Pair (work)", TWO, "bob@example.test", PAIR["bob@example.test"]],
  ];
  const strangers = have.filter((i) => /localhost|127\.0\.0\.1/.test(String(i.body.url ?? "")) && !wanted.some((w) => w[0] === i.body.title));
  if (strangers.length) {
    console.log(`refused: this account already holds other logins for this machine (${strangers.map((i) => i.body.title).join(", ")}); use an account of its own`);
    process.exit(1);
  }
  for (const [title, url, username, password] of wanted) if (!have.some((i) => i.body.title === title)) await client.putItem(newId(), 0, { title, url, username, password });
  await client.logout().catch(() => {});
}

// ---- the pages. Each counts the presses a person would have made (trusted events only). ----
const COUNT = `<script>window.presses = 0; for (const t of ["pointerdown", "mousedown", "click", "keydown", "touchstart"]) addEventListener(t, (e) => { if (e.isTrusted) window.presses++; }, true);</script>`;
const field = (attrs) => `<input ${attrs} style="width:260px;padding:8px">`;
const doc = (title, body) => `<!doctype html><meta charset=utf-8><title>${title}</title><body style="font-family:sans-serif">${COUNT}<h2>${title}</h2>${body}`;
const login = (user = "", pw = "") => `<form>${field(`type=email name=email autocomplete=username value="${user}"`)}${field(`type=password name=pw autocomplete=current-password value="${pw}"`)}<button>Sign in</button></form>`;
const frameOf = (src) => `<iframe id=f src="${src}" style="width:360px;height:200px"></iframe>`;
const routesOne = {
  "/": doc("Sign in", login()),
  "/typed": doc("Sign in (another name typed)", login("someone-else@example.test")),
  "/same": doc("Sign in (the same name typed)", login(SOLO[0])),
  "/half": doc("Sign in (a password typed)", login("", "typed-by-hand")),
  "/signup": doc("Create your account", `<form>${field("type=email name=email autocomplete=username")}${field("type=password name=new-password autocomplete=new-password")}<button>Create</button></form>`),
  "/signup2": doc("Register", `<form>${field("type=email name=email")}${field("type=password name=password")}${field("type=password name=password_confirm")}<button>Register</button></form>`),
  "/change": doc("Change your password", `<form>${field("type=password name=current autocomplete=current-password")}${field("type=password name=new autocomplete=new-password")}${field("type=password name=confirm autocomplete=new-password")}<button>Change</button></form>`),
  "/frame": doc("Frame", login()),
  "/holds-same": doc("The same site in a frame", frameOf("/frame")),
  "/holds-two": doc("Another site in a frame", frameOf(`${TWO}/frame`)),
};
const routesTwo = {
  "/": doc("Sign in", login() + frameOf(`${ONE}/frame`)),
  "/frame": doc("Frame", login()),
  "/holds-one": doc("Another site in a frame", frameOf(`${ONE}/frame`)),
};
const serve = (port, routes) =>
  new Promise((res) => {
    const s = createServer((q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(routes[q.url.split("?")[0]] ?? "<!doctype html><title>none</title>")));
    s.listen(port, "127.0.0.1", () => res(s));
  });
const s1 = await serve(P1, routesOne);
const s2 = await serve(P2, routesTwo);

// ---- the extension, with the website access granted ----
const ext = mkdtempSync(join(tmpdir(), "cap-ext-"));
cpSync(join(here, "..", "dist", "chrome"), ext, { recursive: true });
const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
m.host_permissions = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(m));
const profile = mkdtempSync(join(tmpdir(), "cap-ql-"));
const DEBUG = 9334;
/** One start of the browser with the same profile and the same extension folder (so the same extension id). */
const launch = () =>
  chromium.launchPersistentContext(profile, {
    headless: true,
    channel: "chromium",
    args: [`--remote-debugging-port=${DEBUG}`, `--disable-extensions-except=${ext}`, `--load-extension=${ext}`, "--lang=en-US"],
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
  });
let ctx = await launch();

/** A live background worker (the browser stops an idle one; a page with a sign-in form starts it again). */
async function worker() {
  for (let i = 0; i < 3; i++) {
    for (const w of ctx.serviceWorkers())
      try {
        await w.evaluate(() => 1);
        return w;
      } catch {}
    const coming = ctx.waitForEvent("serviceworker", { timeout: 10_000 }).catch(() => null);
    const p = await ctx.newPage();
    await p.goto(`${ONE}/frame`).catch(() => {});
    const w = await coming;
    await p.close();
    if (w) return w;
  }
  throw new Error("the extension's background did not start");
}

// ---- the real popup, through the debugging port (Playwright does not list popups) ----
const popupTarget = async () => (await (await fetch(`http://127.0.0.1:${DEBUG}/json/list`)).json()).find((x) => x.url.endsWith("/popup.html"));
async function evalIn(target, expr) {
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => (ws.on("open", res), ws.on("error", rej)));
  try {
    const out = await new Promise((res, rej) => {
      const timer = setTimeout(() => rej(new Error("the popup did not answer")), 90_000);
      ws.on("message", (d) => {
        const r = JSON.parse(String(d));
        if (r.id === 1) (clearTimeout(timer), res(r));
      });
      ws.on("close", () => (clearTimeout(timer), res({})));
      ws.send(JSON.stringify({ id: 1, method: "Runtime.evaluate", params: { expression: expr, awaitPromise: true, returnByValue: true } }));
    });
    if (out.result?.exceptionDetails) throw new Error(`in the popup: ${out.result.exceptionDetails.exception?.description ?? out.result.exceptionDetails.text}`);
    return out.result?.result?.value;
  } finally {
    ws.close();
  }
}
/** What the popup shows: "open" (the vault), "pin" (the four digits), "master" (the master password), "setup", or "" while it draws.
 * The popup speaks the machine's language, so nothing here reads its words. */
const VIEW = `(() => document.querySelector("[data-testid=passcode-row]") ? "open" : document.querySelector("input[type=password][name=password]") ? "master" : document.querySelector("input.pin") ? "pin" : document.querySelector("button") && !document.querySelector("input") ? "setup" : "")()`;
const HELPERS = `const sleep = (ms) => new Promise((r) => setTimeout(r, ms)); const view = () => ${VIEW};
const bad = () => document.querySelector("p.status.bad")?.textContent ?? "";
const settled = async () => { for (let i = 0; i < 150 && !view(); i++) await sleep(100); return view(); };`;
/** Closes the popup if one is open, opens a new one (it draws what the background says now) and runs `body` in it. */
async function inPopup(body) {
  const old = await popupTarget();
  if (old) {
    await evalIn(old, "window.close()").catch(() => {});
    for (let i = 0; i < 40 && (await popupTarget()); i++) await sleep(100);
  }
  let why = "";
  for (let i = 0; i < 40; i++) {
    if (i % 6 === 0) await ctx.pages().at(-1)?.bringToFront().catch(() => {}); // the popup opens on the active window
    if (i % 6 === 0) await (await worker()).evaluate(() => chrome.action.openPopup()).catch((e) => (why = String(e?.message ?? e).split("\n")[0]));
    const t = await popupTarget();
    if (t) return evalIn(t, `(async () => { ${HELPERS} await settled(); ${body} })()`);
    await sleep(250);
  }
  throw new Error(`no popup (${why})`);
}
const popupView = () => inPopup("return view();");
/** Types four digits into the box of the locked popup; ms from the fourth digit to what the popup shows next. */
const typePin = (pin) =>
  inPopup(`
    const box = document.querySelector("input.pin");
    if (view() !== "pin" || !box) return { view: view(), text: document.body.innerText, said: "", left: NaN, ms: 0 };
    const t0 = performance.now();
    box.value = ${jsLit(pin)};
    box.dispatchEvent(new Event("input", { bubbles: true }));
    for (let i = 0; i < 3000; i++) {
      if (view() !== "pin" || (!box.disabled && bad())) break;
      await sleep(10);
    }
    return { view: view(), text: document.body.innerText, said: bad(), left: Number(bad().match(/[0-9]+/)?.[0] ?? NaN), ms: performance.now() - t0 };`);
const setPin = (pin) =>
  inPopup(`
    const row = document.querySelector("[data-testid=passcode-row]");
    if (!row) return "not open: " + view();
    row.open = true;
    for (let n = 0; n < 2; n++) {
      const box = row.querySelector("input.pin");
      box.value = ${jsLit(pin)};
      box.dispatchEvent(new Event("input", { bubbles: true }));
      await sleep(150);
    }
    for (let i = 0; i < 300; i++) {
      const now = document.querySelector("[data-testid=passcode-row]");
      if (now && !now.querySelector("[data-testid=passcode-off]").hidden) return true;
      await sleep(100);
    }
    return document.body.innerText;`);
const pressLock = () =>
  inPopup(`
    if (view() !== "open") return "not open: " + view();
    document.querySelector("header button.ghost").click();
    for (let i = 0; i < 100 && (view() === "open" || !view()); i++) await sleep(100);
    return view();`);
const typeMaster = () =>
  inPopup(`
    const pw = document.querySelector("input[type=password][name=password]");
    if (!pw) return { view: view(), ms: 0 };
    const t0 = performance.now();
    pw.value = ${jsLit(PASSWORD)};
    pw.dispatchEvent(new Event("input", { bubbles: true }));
    pw.form.requestSubmit();
    for (let i = 0; i < 600 && view() !== "open"; i++) await sleep(100);
    return { view: view(), ms: performance.now() - t0, text: view() === "open" ? "" : document.body.innerText };`);

// ---- what a page shows ----
const read = (f) => f.evaluate(() => [...document.querySelectorAll("input")].map((i) => i.value));
const iconCount = (f) => f.evaluate(() => [...document.documentElement.children].filter((e) => e.tagName === "DIV").length);
const iconBoxes = (f) => f.evaluate(() => [...document.documentElement.children].filter((e) => e.tagName === "DIV").map((d) => d.getBoundingClientRect().toJSON()));
/** Opens `url` and waits until its boxes hold `want` (at most 8 s). Returns what they hold and how long it took. */
async function opened(page, url, want) {
  const t0 = Date.now();
  await page.goto(url);
  let v = [];
  for (const end = Date.now() + 8000; Date.now() < end; await sleep(50)) {
    v = await read(page);
    if (JSON.stringify(v) === JSON.stringify(want)) break;
  }
  return { v, ms: Date.now() - t0, same: JSON.stringify(v) === JSON.stringify(want) };
}
/** Opens `url`, waits until the extension has looked at it (the icon is there, where one is expected) and 2.5 s more. */
async function leftAlone(page, url, frame = null, icons = true) {
  await page.goto(url);
  const f = () => (frame ? page.frames().find((x) => x.url().startsWith(frame)) : page.mainFrame());
  if (icons) for (const end = Date.now() + 6000; Date.now() < end && (!f() || (await iconCount(f()).catch(() => 0)) === 0); ) await sleep(100);
  await sleep(2500);
  return read(f());
}
const state = (page) => page.evaluate(() => ({ presses: window.presses, focus: document.activeElement?.tagName }));
const registered = async (want) => {
  for (const end = Date.now() + 10_000; Date.now() < end; await sleep(100)) if ((await (await worker()).evaluate(() => chrome.scripting.getRegisteredContentScripts())).length === want) return true;
  return false;
};

const times = { master: [], pin: [], fill: [] };
try {
  let sw = await worker();
  await sw.evaluate(([server, email]) => chrome.storage.local.set({ server, email }), [SERVER, EMAIL]);
  ok(await registered(1), "the icon script is registered for the granted origins");
  const extId = new URL(sw.url()).host;
  let page = await ctx.newPage();

  // ---------- locked ----------
  ok(JSON.stringify(await leftAlone(page, `${ONE}/`)) === '["",""]', "locked: the sign-in page of a saved login stays empty");

  // ---------- the master password, once ----------
  const first = await typeMaster();
  ok(first.view === "open", `unlocked with the master password in the popup (${first.view === "open" ? secs(first.ms) : first.text})`);
  times.master.push(first.ms);
  await page.bringToFront();

  // ---------- 3. one saved login: filled when the page opens ----------
  let r = await opened(page, `${ONE}/`, SOLO);
  let st = await state(page);
  ok(r.same, `one saved login: the ID and the password are in when the page opens (${JSON.stringify(r.v.map((x) => (x ? "filled" : "")))}, ${secs(r.ms)} after the address was opened)`);
  ok(st.presses === 0, `presses made on that page: ${st.presses}`);
  ok(st.focus === "BODY", `the focus was not moved (${st.focus})`);
  if (r.same) times.fill.push(r.ms);
  if (shots) await page.screenshot({ path: join(shots, "1-filled-on-open.png") });
  r = await opened(page, `${ONE}/`, SOLO);
  ok(r.same && (await state(page)).presses === 0, `opened again: filled again, presses 0 (${secs(r.ms)})`);
  if (r.same) times.fill.push(r.ms);

  let v = await leftAlone(page, `${ONE}/typed`);
  ok(v[0] === "someone-else@example.test" && v[1] === "", `another name is typed there: nothing is replaced, no password goes in (${JSON.stringify(v)})`);
  v = await leftAlone(page, `${ONE}/half`);
  ok(v[1] === "typed-by-hand", `a password typed by hand is not replaced (${v[1]})`);
  r = await opened(page, `${ONE}/same`, SOLO);
  ok(r.same, "the same name is there already: only the empty password box is filled");

  // ---------- not a sign-in ----------
  v = await leftAlone(page, `${ONE}/signup`);
  ok(v.every((x) => x === ""), `a sign-up page (new-password) stays empty (${JSON.stringify(v)})`);
  v = await leftAlone(page, `${ONE}/signup2`);
  ok(v.every((x) => x === ""), `a sign-up page with two password boxes stays empty (${JSON.stringify(v)})`);
  v = await leftAlone(page, `${ONE}/change`, null, false);
  ok(v.every((x) => x === ""), `a change-of-password page stays empty (${JSON.stringify(v)})`);

  // ---------- frames ----------
  v = await leftAlone(page, `${TWO}/holds-one`, `${ONE}/frame`, false);
  ok(v.every((x) => x === ""), `the site with one login inside a page of another site: its frame stays empty (${JSON.stringify(v)})`);
  ok((await iconCount(page.frames().find((x) => x.url().startsWith(`${ONE}/frame`)))) === 0, "and gets no icon");
  await page.goto(`${ONE}/holds-same`);
  const sameFrame = () => page.frames().find((x) => x.url().startsWith(`${ONE}/frame`));
  v = [];
  for (const end = Date.now() + 8000; Date.now() < end && JSON.stringify(v) !== JSON.stringify(SOLO); await sleep(100)) v = sameFrame() ? await read(sameFrame()) : [];
  ok(JSON.stringify(v) === JSON.stringify(SOLO), `a frame of the same site that holds the sign-in form is filled (${JSON.stringify(v.map((x) => (x ? "filled" : "")))})`);

  // ---------- several logins ----------
  v = await leftAlone(page, `${TWO}/`);
  ok(v[0] === "" && v[1] === "", `several saved logins, none picked yet: nothing is filled (${JSON.stringify(v.slice(0, 2))})`);
  ok((await read(page.frames().find((x) => x.url().startsWith(`${ONE}/frame`)))).every((x) => x === ""), "and the other site's frame in that page stays empty");
  let hs = await iconBoxes(page);
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await sleep(800);
  hs = await iconBoxes(page);
  const box = hs[2];
  if (shots) await page.screenshot({ path: join(shots, "2-list-of-two.png") });
  if (box) await page.mouse.click(box.x + 40, box.y + 50);
  v = [];
  for (const end = Date.now() + 6000; Date.now() < end && !v[1]; await sleep(100)) v = await read(page);
  const picked = v[0];
  ok(!!box && picked in PAIR && v[1] === PAIR[picked], `picked one from the icon's list: it is filled (${picked})`);
  r = await opened(page, `${TWO}/`, [picked, PAIR[picked]]);
  st = await state(page);
  ok(r.same && st.presses === 0, `the next time the page opens, the picked one is in with no press (${r.v[0]}, presses ${st.presses}, ${secs(r.ms)})`);
  if (r.same) times.fill.push(r.ms);
  v = await leftAlone(page, `${ONE}/holds-two`, `${TWO}/frame`, false);
  ok(v.every((x) => x === ""), `that site inside a page of another site: its frame stays empty (${JSON.stringify(v)})`);

  // ---------- the setting off (the real checkbox) ----------
  const opts = await ctx.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  await opts.waitForSelector("#autofill");
  await sleep(500);
  ok(await opts.isChecked("#autofill"), "settings: “Fill in … when a sign-in page opens” is on by default");
  ok((await opts.inputValue("#lock-after")) === "0", "settings: “Lock after” is “Never” by default");
  await opts.uncheck("#autofill");
  await sleep(300);
  await page.bringToFront();
  v = await leftAlone(page, `${ONE}/`);
  ok(v.every((x) => x === "") && (await iconCount(page)) === 2, `with the setting off nothing is filled; the icon stays (${JSON.stringify(v)})`);
  await opts.bringToFront();
  await opts.check("#autofill");
  await sleep(300);
  await page.bringToFront();
  ok((await opened(page, `${ONE}/`, SOLO)).same, "the setting on again: filled again");

  // ---------- 1. the browser closed and started again ----------
  await sleep(1500); // the session is being kept (IndexedDB) right after the unlock; a person does not quit within a second
  await ctx.close();
  let t0 = Date.now();
  ctx = await launch();
  page = await ctx.newPage();
  r = await opened(page, `${ONE}/`, SOLO);
  ok(r.same && (await state(page)).presses === 0, `browser started again with the same profile: the page is filled, no password asked, presses 0 (${secs(Date.now() - t0)} after the start)`);
  if (!r.same) {
    const reg = await (await worker()).evaluate(() => chrome.scripting.getRegisteredContentScripts()).catch((e) => String(e));
    note(`not filled: boxes ${JSON.stringify(r.v)}, icons ${await iconCount(page)}, registered scripts ${JSON.stringify(reg).slice(0, 200)}`);
    await sleep(12_000);
    note(`12 s later, same page: ${JSON.stringify((await read(page)).map((x) => (x ? "filled" : "")))}, icons ${await iconCount(page)}`);
    const r2 = await opened(page, `${ONE}/`, SOLO);
    note(`opened once more: ${r2.same ? "filled" : "empty"} (${secs(r2.ms)})`);
  }
  ok((await popupView()) === "open", "and the popup shows the vault, not a password box");
  await page.bringToFront();

  // ---------- 2. the four digits ----------
  ok((await setPin("4826")) === true, "a four-digit passcode is set in the popup");
  ok((await pressLock()) === "pin", "“Lock”: the popup asks for the four digits");
  await page.bringToFront();
  v = await leftAlone(page, `${ONE}/`);
  ok(v.every((x) => x === ""), `locked: the sign-in page stays empty (${JSON.stringify(v)})`);
  if (shots) {
    await popupView();
    await sleep(300);
  }
  let p = await typePin("0000");
  ok(p.view === "pin" && p.left === 4, `a wrong passcode: still locked, 4 tries left (${p.view}: “${p.said}”)`);
  p = await typePin("4826");
  ok(p.view === "open", `the right four digits open it: ${secs(p.ms)} from the fourth digit to the open vault`);
  if (p.view === "open") times.pin.push(p.ms);
  await page.bringToFront();
  ok((await opened(page, `${ONE}/`, SOLO)).same, "open again: the page is filled");

  // locked with the passcode, then the browser started again
  ok((await pressLock()) === "pin", "locked again");
  await sleep(1500);
  await ctx.close();
  ctx = await launch();
  page = await ctx.newPage();
  v = await leftAlone(page, `${ONE}/`);
  ok(v.every((x) => x === ""), "browser started again while locked: the page stays empty");
  ok((await popupView()) === "pin", "and the popup asks for the four digits, not the master password");
  p = await typePin("4826");
  ok(p.view === "open", `the four digits open it after the restart (${secs(p.ms)})`);
  if (p.view === "open") times.pin.push(p.ms);

  // five wrong tries
  ok((await pressLock()) === "pin", "locked again");
  const left = [];
  for (const wrong of ["1111", "2222", "3333", "4444"]) {
    p = await typePin(wrong);
    left.push(p.view === "pin" ? p.left : p.view);
  }
  ok(JSON.stringify(left) === "[4,3,2,1]", `four wrong tries count down (${JSON.stringify(left)})`);
  p = await typePin("5555");
  ok(p.view === "master" && p.said !== "", `the fifth wrong try: only the master password is offered (${p.view}: “${p.said}”)`);
  ok((await popupView()) === "master", "the popup opened again: still the master password only (no box for the digits)");
  await page.bringToFront();
  v = await leftAlone(page, `${ONE}/`);
  ok(v.every((x) => x === ""), "and the page stays empty");
  const again = await typeMaster();
  ok(again.view === "open", `the master password opens it (${again.view === "open" ? secs(again.ms) : again.text})`);
  if (again.view === "open") times.master.push(again.ms);
  ok((await inPopup(`return document.querySelector("[data-testid=passcode-off]")?.hidden;`)) === true, "the old passcode is gone: the popup offers to set one");

  // ---------- the time until the lock ----------
  ok((await setPin("7139")) === true, "a new passcode is set");
  sw = await worker();
  const nextAlarm = () => sw.evaluate(async () => (await chrome.alarms.get("autolock"))?.scheduledTime ?? null);
  const moveClock = (ms) =>
    sw.evaluate((by) => {
      globalThis.__realNow ??= Date.now.bind(Date);
      Date.now = () => globalThis.__realNow() + by;
    }, ms);
  const DAY = 86_400_000;
  // "Never": a day later nothing has locked
  let at = await nextAlarm();
  await moveClock(DAY);
  for (const end = Date.now() + 90_000; Date.now() < end && (await nextAlarm()) === at; ) await sleep(1000);
  await sleep(1500);
  const looked = (await nextAlarm()) !== at;
  ok(looked && (await popupView()) === "open", `“Never”: the background's clock a day ahead, the once-a-minute look ran (${looked}): still open`);
  // 5 minutes chosen on the options page
  const opts2 = await ctx.newPage();
  await opts2.goto(`chrome-extension://${extId}/options.html`);
  await opts2.waitForSelector("#lock-after option[value='5']", { state: "attached" });
  const choices = await opts2.evaluate(() => [...document.querySelectorAll("#lock-after option")].map((o) => o.textContent));
  await opts2.selectOption("#lock-after", "5");
  await sleep(500);
  ok((await sw.evaluate(async () => (await chrome.storage.local.get("lockAfter")).lockAfter)) === 5, `“Lock after 5 minutes” chosen on the options page (choices: ${choices.join(" / ")})`);
  await opts2.close();
  at = await nextAlarm();
  for (const end = Date.now() + 90_000; Date.now() < end && (await nextAlarm()) === at; ) await sleep(1000);
  await sleep(1500);
  ok((await nextAlarm()) !== null, "one look within the five minutes: still open");
  await moveClock(DAY + 5 * 60_000 + 1000);
  t0 = Date.now();
  let lockedAt = null;
  for (const end = Date.now() + 90_000; Date.now() < end && lockedAt === null; await sleep(500)) if ((await nextAlarm().catch(() => null)) === null) lockedAt = Date.now();
  ok(lockedAt !== null, `five minutes passed on the background's clock: locked at the next look (${lockedAt ? secs(lockedAt - t0) : "not within 90 s"})`);
  ok((await popupView()) === "pin", "the popup asks for the four digits");
  await page.bringToFront();
  v = await leftAlone(page, `${ONE}/`);
  ok(v.every((x) => x === ""), "and the page stays empty");
  p = await typePin("7139");
  ok(p.view === "open", `the four digits open it (${secs(p.ms)})`);
  if (p.view === "open") times.pin.push(p.ms);
  // two more, for the time alone
  for (let i = 0; i < 2; i++) {
    if ((await pressLock()) !== "pin") break;
    p = await typePin("7139");
    if (p.view === "open") times.pin.push(p.ms);
  }
  if (shots) await page.screenshot({ path: join(shots, "3-end.png") });

  const mid = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
  const line = (a) => (a.length ? `${a.map(secs).join(", ")} (middle ${secs(mid(a))})` : "not measured");
  note(`four digits → open vault: ${line(times.pin)}`);
  note(`master password → open vault: ${line(times.master)}`);
  note(`address opened → ID and password in the boxes, presses 0: ${line(times.fill)}`);
  // back to the defaults (the profile is thrown away anyway)
  await (await worker()).evaluate(() => chrome.storage.local.remove(["lockAfter", "autofill"])).catch(() => {});
} catch (e) {
  ok(false, `the test stopped: ${e?.stack ?? e}`);
} finally {
  await ctx.close().catch(() => {});
  s1.close();
  s2.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  rmSync(ext, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
console.log(failures ? `${failures} failure(s)` : "quick-lock: all passed");
process.exit(failures ? 1 : 0);
