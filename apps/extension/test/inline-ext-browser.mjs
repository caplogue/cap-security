// #2176: the icon in login fields with the real built extension in Chromium and a
// real vault (a local `wrangler dev` of apps/server; the account must exist):
//
//   CAP_E2E_SERVER=http://localhost:8787 CAP_E2E_EMAIL=… CAP_E2E_PASSWORD=… \
//   node scripts/build.mjs && node test/inline-ext-browser.mjs [screenshot-dir]
//
// Checks: while locked nothing is filled and the icon offers only "Unlock";
// unlocked, the icon sits in the login fields of the page and of a same-origin
// iframe but not in an iframe of another site, nor on a page without a matching
// login; the page's own script cannot read the icon or the list (closed shadow
// roots, no names in the DOM); a click on the icon lists the logins and picking
// one fills it; the setting turns the icon off.
//
// #5169: a sign-in page is now filled when it opens. This site has two saved
// logins, so nothing is filled until one was picked from the list; after that
// the picked one is in the top page's fields as soon as the page opens again.
// (One saved login, sign-up pages, other sites' frames: test/quick-lock-ext-browser.mjs.)
//
// The browser's "allow access to websites" dialog cannot be clicked headless, so the
// copy loaded here declares the same origins the options page asks for as granted.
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

// ---- the vault: two logins for the test site, one for another site ----
const core = await build({ stdin: { contents: 'export { CapClient, newId } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { CapClient, newId } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);
const A = 9301;
const B = 9302;
const client = new CapClient(SERVER);
await client.login(EMAIL, PASSWORD);
const have = new Set((await client.sync({})).items.filter((i) => !i.deleted).map((i) => i.body?.title));
for (const [title, url, username, password] of [
  ["Local test", `http://localhost:${A}`, "alice@example.test", "site-pass-ONE"],
  ["Local test (work)", `http://localhost:${A}`, "bob@example.test", "site-pass-TWO"],
  ["Elsewhere", "https://other.example", "eve@example.test", "other-pass"],
])
  if (!have.has(title)) await client.putItem(newId(), 0, { title, url, username, password });

// ---- test pages: A = the site (localhost), B = another site (127.0.0.1) ----
const LOGIN = (h) => `<form><h2>${h}</h2><input type=email name=email autocomplete=username style="width:260px;padding:8px">
<input type=password name=pw autocomplete=current-password style="width:260px;padding:8px"><button>Sign in</button></form>`;
const pageA = `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><body style="font-family:sans-serif">
${LOGIN("Top page")}
<iframe id=same src="/frame" style="width:340px;height:170px"></iframe>
<iframe id=cross src="http://127.0.0.1:${B}/frame" style="width:340px;height:170px"></iframe>
<script>
window.peek = () => [...document.documentElement.children].filter((e) => e.tagName === "DIV").map((d) => ({ shadow: d.shadowRoot === null ? null : "open", text: d.textContent, html: d.innerHTML }));
</script>`;
const frame = `<!doctype html><meta charset=utf-8><body style="font-family:sans-serif">${LOGIN("Frame")}<script>window.peek = () => [...document.documentElement.children].filter((e) => e.tagName === "DIV").length;</script>`;
const serve = (port, routes) =>
  new Promise((res) => {
    const s = createServer((q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(routes[q.url] ?? routes["/"])));
    s.listen(port, "127.0.0.1", () => res(s));
  });
const sa = await serve(A, { "/": pageA, "/frame": frame });
const sb = await serve(B, { "/": `<!doctype html><meta charset=utf-8><body>${LOGIN("No saved login here")}<script>window.peek = () => [...document.documentElement.children].filter((e) => e.tagName === "DIV").length;</script>`, "/frame": frame });

// ---- the extension, with the website access granted ----
const ext = mkdtempSync(join(tmpdir(), "cap-ext-"));
cpSync(join(here, "..", "dist", "chrome"), ext, { recursive: true });
const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
m.host_permissions = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
writeFileSync(join(ext, "manifest.json"), JSON.stringify(m));
const profile = mkdtempSync(join(tmpdir(), "cap-inl-"));
const DEBUG = 9333;
const ctx = await chromium.launchPersistentContext(profile, {
  headless: true,
  channel: "chromium",
  args: [`--remote-debugging-port=${DEBUG}`, `--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  viewport: { width: 1280, height: 800 },
});

/** Runs `expr` in the real popup (only it may unlock; Playwright does not list popups, so through the debugging port). */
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

/** The icon hosts' boxes in a frame (what a person sees; the page itself gets no handle inside). */
const hosts = (f) => f.evaluate(() => [...document.documentElement.children].filter((e) => e.tagName === "DIV").map((d) => d.getBoundingClientRect().toJSON()));
const values = (f) => f.evaluate(() => [document.querySelector("[name=email]").value, document.querySelector("[name=pw]").value]);

try {
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 15_000 });
  await sw.evaluate(([server, email]) => chrome.storage.local.set({ server, email }), [SERVER, EMAIL]);
  const reg = await registeredWhen(sw, (r) => r.length === 1);
  ok(reg.length === 1 && reg[0].id === "cap-inline" && reg[0].allFrames, `the icon script is registered for the granted origins (${JSON.stringify(reg.map((r) => r.matches))})`);

  // locked
  const page = await ctx.newPage();
  await page.goto(`http://localhost:${A}/`);
  await page.waitForTimeout(1500);
  ok(JSON.stringify(await values(page)) === '["",""]', "3. opening the page fills nothing (locked)");
  let hs = await hosts(page);
  ok(hs.length === 2, `locked: the icon is in the login fields (${hs.length})`);
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await page.waitForTimeout(600);
  hs = await hosts(page);
  ok(hs.length === 3, "locked: a click on the icon opens the small box");
  if (shots) await page.screenshot({ path: join(shots, "1-locked-pc.png") });
  ok(!(await page.evaluate(() => document.documentElement.innerText)).includes("alice"), "locked: no login name anywhere in the page");

  // unlock in the real popup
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

  // unlocked: the site's page
  await page.bringToFront();
  await page.reload();
  await page.waitForTimeout(2000);
  ok(JSON.stringify(await values(page)) === '["",""]', "3. opening the page fills nothing (unlocked: two saved logins, none picked yet)");
  hs = await hosts(page);
  const r = await page.evaluate(() => {
    const u = document.querySelector("[name=email]").getBoundingClientRect();
    const p = document.querySelector("[name=pw]").getBoundingClientRect();
    return { u: u.toJSON(), p: p.toJSON() };
  });
  const atRight = (h, f) => Math.abs(h.x + h.width - (f.x + f.width)) <= 12 && h.y >= f.y && h.y + h.height <= f.y + f.height;
  ok(hs.length === 2 && atRight(hs[0], r.u) && atRight(hs[1], r.p), "1. the icon sits at the right end of the ID and password fields");
  const same = page.frames().find((f) => f.url().endsWith(`:${A}/frame`));
  const cross = page.frames().find((f) => f.url().startsWith(`http://127.0.0.1:${B}/`));
  ok((await hosts(same)).length === 2, "the same-origin iframe gets the icon too");
  ok((await cross.evaluate(() => window.peek())) === 0, "4. the iframe of another site gets no icon");
  const peek = await page.evaluate(() => window.peek());
  ok(peek.length === 2 && peek.every((p) => p.shadow === null && p.text === "" && p.html === ""), "5. the page's script sees closed shadow roots only (no handle, no text)");
  if (shots) await page.screenshot({ path: join(shots, "2-icons-pc.png") });

  // a faked click does nothing
  await page.evaluate(() => document.documentElement.lastElementChild.dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true, clientX: 1, clientY: 1 })));
  await page.waitForTimeout(400);
  ok((await hosts(page)).length === 2, "a click the page fakes opens nothing");

  // click → list → pick
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await page.waitForTimeout(700);
  hs = await hosts(page);
  const box = hs[2];
  ok(hs.length === 3 && box && box.height > 60, `2. a click on the icon opens the list (${box ? Math.round(box.height) : 0}px)`);
  const text = await page.evaluate(() => document.documentElement.innerText);
  const listPeek = await page.evaluate(() => window.peek());
  ok(!text.includes("alice") && !text.includes("bob") && listPeek.every((p) => p.shadow === null && p.text === ""), "5. the names in the list are not readable by the page");
  ok(JSON.stringify(await values(page)) === '["",""]', "2. the list being open fills nothing");
  if (shots) await page.screenshot({ path: join(shots, "3-list-pc.png") });
  // first row: under the "CAP SECURITY" heading
  await page.mouse.click(box.x + 40, box.y + 50);
  await page.waitForTimeout(1500);
  const v = await values(page);
  ok((v[0] === "bob@example.test" && v[1] === "site-pass-TWO") || (v[0] === "alice@example.test" && v[1] === "site-pass-ONE"), `2. picking one login fills its ID and password (${v[0]})`);
  ok((await hosts(page)).length === 2, "the list closes after the fill");
  const sv = await same.evaluate(() => [document.querySelector("[name=email]").value, document.querySelector("[name=pw]").value]);
  ok(JSON.stringify(sv) === '["",""]', "only the frame of the clicked icon is filled (the iframe stays empty)");

  // the icon inside the same-origin iframe fills that iframe
  const fh = await hosts(same);
  const fr = await (await page.$("#same")).boundingBox();
  await page.mouse.click(fr.x + fh[1].x + 9, fr.y + fh[1].y + 9);
  await page.waitForTimeout(700);
  const fhs = await hosts(same);
  const fbox = fhs.length === 3 ? fhs[2] : null;
  if (shots) await page.screenshot({ path: join(shots, "5-iframe-list-pc.png") });
  if (fbox) await page.mouse.click(fr.x + fbox.x + 40, fr.y + fbox.y + 50);
  if (shots) await page.screenshot({ path: join(shots, "5-iframe-pc.png") });
  await page.waitForTimeout(1500);
  const fv = await same.evaluate(() => [document.querySelector("[name=email]").value, document.querySelector("[name=pw]").value]);
  ok(!!fbox && fv[0].endsWith("@example.test") && fv[1].startsWith("site-pass-"), `picking in the iframe's list fills the iframe (${fv[0]})`);

  // #5169: the login picked last is filled when the page opens again, with no click
  const last = fbox ? fv : v;
  // phone width
  await page.setViewportSize({ width: 390, height: 844 });
  await page.reload();
  let again = [];
  for (const end = Date.now() + 8000; Date.now() < end && JSON.stringify(again) !== JSON.stringify(last); await page.waitForTimeout(100)) again = await values(page);
  ok(JSON.stringify(again) === JSON.stringify(last), `#5169: opened again, the login picked last is filled without a click (${again[0] || "nothing"})`);
  await page.waitForTimeout(1000);
  hs = await hosts(page);
  await page.mouse.click(hs[1].x + 9, hs[1].y + 9);
  await page.waitForTimeout(700);
  if (shots) await page.screenshot({ path: join(shots, "4-list-phone.png") });
  const pb = (await hosts(page))[2];
  ok(pb && pb.x >= 0 && pb.x + pb.width <= 390, "phone width: the list stays on the screen");
  await page.setViewportSize({ width: 1280, height: 800 });

  // a page of a site with no saved login
  const other = await ctx.newPage();
  await other.goto(`http://127.0.0.1:${B}/`);
  await other.waitForTimeout(1500);
  ok((await other.evaluate(() => window.peek())) === 0, "1. no matching login: no icon");
  await other.close();

  // the setting off
  // #2175: the script stays while "save after signing in" is on; the icon goes either way
  await sw.evaluate(() => chrome.storage.local.set({ inlineIcons: false, askSave: false }));
  ok((await registeredWhen(sw, (r) => r.length === 0)).length === 0, "6. turning the settings off unregisters the script");
  await sw.evaluate(() => chrome.storage.local.remove("askSave"));
  await registeredWhen(sw, (r) => r.length === 1);
  await page.reload();
  await page.waitForTimeout(1500);
  ok((await hosts(page)).length === 0, "6. with the setting off the icon is gone");
  ok(JSON.stringify(await values(page)) === '["",""]', "6. and with the icon off nothing is filled when the page opens (#5169)");
  await sw.evaluate(() => chrome.storage.local.remove(["inlineIcons", "askSave"]));
} finally {
  await ctx.close();
  sa.close();
  sb.close();
  rmSync(profile, { recursive: true, force: true });
  rmSync(ext, { recursive: true, force: true });
}
console.log(failures ? `${failures} failure(s)` : "inline: all passed");
process.exit(failures ? 1 : 0);
