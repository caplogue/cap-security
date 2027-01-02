// #5585: "Allow screen recording" (src/ui/capture.ts) talks to the iOS app's bridge (App/Sources/CaptureBridge.swift).
// Hidden without the app; off at first; turning on asks first and says what a recording shows; off again needs no question;
// a bad answer from the app is shown and changes nothing. node test/capture.mjs
import { build } from "esbuild";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const js = (await build({ stdin: { contents: 'import { captureSection } from "./src/ui/capture.ts"; window.captureSection = captureSection;', resolveDir: join(here, ".."), loader: "ts" }, bundle: true, write: false, format: "iife" })).outputFiles[0].text;
// the app's side, as CaptureBridge.swift answers: {op:"state"} and {op:"set",on} -> {ok,on}; kept outside the page (the device)
const fake = `window.__calls=[];window.__on=false;window.__bad=false;
window.webkit={messageHandlers:{capCapture:{postMessage:async(m)=>{window.__calls.push(m);if(window.__bad)return {ok:false,error:"bad request"};
  if(m&&m.op==="state")return {ok:true,on:window.__on};if(m&&m.op==="set"&&typeof m.on==="boolean"){window.__on=m.on;return {ok:true,on:window.__on}}return {ok:false,error:"bad request"}}}}};`;
const page = (withApp) => `<!doctype html><meta charset="utf-8"><body><script>${withApp ? fake : ""}</script><script>${js}</script><script>(async()=>{const c=captureSection();document.body.append(c.el);await c.load();window.__ready=true})()</script>`;
const srv = createServer((req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(page(req.url !== "/browser")); }).listen(0);
const base = `http://localhost:${srv.address().port}`;
const b = await chromium.launch();
let fail = 0;
const ok = (c, m) => { console.log((c ? "ok  " : "NG  ") + m); if (!c) fail++; };
const p = await b.newPage();
const visible = (id) => p.locator(`[data-testid=${id}]`).isVisible();
const text = (id) => p.locator(`[data-testid=${id}]`).textContent();

await p.goto(`${base}/browser`); await p.waitForFunction(() => window.__ready);
ok(!(await visible("capture-section")), "a browser (no app): not shown");

await p.goto(`${base}/app`); await p.waitForFunction(() => window.__ready);
ok(await visible("capture-section"), "the iOS app: shown");
ok(/^Off for this device/.test(await text("capture-status")) && !(await visible("capture-warning")), "off at first: a recording shows a black screen, no warning");
ok((await text("capture-toggle")) === "Allow screen recording", "the button turns it on");
// turning on asks first: declined = nothing sent
// one handler for every question: answer says accept or dismiss, the questions are counted
let answer = "dismiss", asked = "", questions = 0;
p.on("dialog", (d) => { questions++; asked = d.message(); void (answer === "accept" ? d.accept() : d.dismiss()); });
await p.click("[data-testid=capture-toggle]");
await p.waitForTimeout(200);
ok(/will show your passwords/.test(asked), "turning on asks first and says what a recording shows");
ok((await p.evaluate(() => window.__calls.filter((c) => c.op === "set").length)) === 0 && !(await p.evaluate(() => window.__on)), "declined: nothing saved");
answer = "accept";
await p.click("[data-testid=capture-toggle]");
await p.waitForFunction(() => window.__on === true);
await p.waitForFunction(() => /^On for this device/.test(document.querySelector("[data-testid=capture-status]").textContent));
ok(await visible("capture-warning"), "on: the warning shows (recordings show the passwords; turn it off afterwards)");
ok(JSON.stringify(await p.evaluate(() => window.__calls.at(-1))) === '{"op":"set","on":true}', "sent {op:set,on:true}");
// kept by the app: a new page (a sign-out or a new account loads the page again) reads it back as on
await p.reload(); await p.waitForFunction(() => window.__ready);
await p.evaluate(() => { window.__on = true; });
await p.goto(`${base}/app`); await p.evaluate(async () => { window.__on = true; });
const again = await p.evaluate(async () => { const c = window.captureSection(); document.body.replaceChildren(c.el); await c.load(); return document.querySelector("[data-testid=capture-status]").textContent; });
ok(/^On for this device/.test(again), "loaded again with the app's setting on: shown as on");
// off again: no question
const before = questions;
await p.click("[data-testid=capture-toggle]");
await p.waitForFunction(() => window.__on === false);
await p.waitForTimeout(100);
ok(questions === before && /^Off for this device/.test(await text("capture-status")) && !(await visible("capture-warning")), "turning off: no question, off, no warning");
// the app says no: an error, the setting shown as before
await p.evaluate(() => { window.__bad = true; });
await p.click("[data-testid=capture-toggle]");
await p.waitForTimeout(300);
ok(/^Off for this device/.test(await text("capture-status")) && /did not save/.test(await p.locator(".error, [role=alert]").first().textContent().catch(() => "")), "a bad answer: the error shows, still off");

await b.close(); srv.close();
if (fail) { console.log(`${fail} failed`); process.exit(1); }
console.log("capture: all passed");
