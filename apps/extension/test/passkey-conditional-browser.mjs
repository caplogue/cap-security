// #1666: a conditional (autofill) passkey request in a real Chromium, with the built
// passkey-page.js and passkey-bridge.js and a fake background that speaks the port
// protocol (protocol.ts) and signs with the real @cap/core. Checks: page load opens no
// window (no "pick"), the suggestion appears under the username field (autocomplete
// "webauthn") only on focus, a real click signs in with a valid signature and stops the
// browser's own request; if the browser's own request answers first, ours is cancelled.
//
//   node scripts/build.mjs && node test/passkey-conditional-browser.mjs
import { createPrivateKey, createPublicKey, createHash, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "..", "dist", "chrome");
const pageJs = readFileSync(join(dist, "passkey-page.js"), "utf8");
const bridgeJs = readFileSync(join(dist, "passkey-bridge.js"), "utf8");
const shots = process.env.SHOTS_DIR;

// the real signing code from @cap/core, bundled for node
const core = await build({ stdin: { contents: 'export { createPasskey, getAssertion } from "@cap/core";', resolveDir: here }, bundle: true, format: "esm", platform: "node", write: false });
const { createPasskey, getAssertion } = await import(`data:text/javascript;base64,${Buffer.from(core.outputFiles[0].contents).toString("base64")}`);

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};
const b64u = (s) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");

const PAGE = (lang) => `<!doctype html><html lang="${lang}"><meta charset=utf-8><meta name=viewport content="width=device-width">
<body style="font:16px system-ui;padding:24px">
<h1>Sign in</h1>
<form><label>Email<br><input id=user name=user autocomplete="username webauthn" style="width:280px;padding:8px"></label><br><br>
<label>Password<br><input type=password autocomplete=current-password style="width:280px;padding:8px"></label></form>
<script>
window.result = null; window.failed = null;
navigator.credentials.get({ mediation: "conditional", publicKey: { challenge: new TextEncoder().encode("challenge-challenge-challenge-1666"), rpId: "localhost", allowCredentials: [] } })
  .then((c) => { const r = c.response; const e = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
    window.result = { id: c.id, type: c.type, clientDataJSON: e(r.clientDataJSON), authenticatorData: e(r.authenticatorData), signature: e(r.signature), own: !!c.__own }; },
    (e) => { window.failed = String(e && e.name); });
</script>`;

const server = createServer((q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(PAGE(q.url.includes("ja") ? "ja" : "en"))));
await new Promise((res) => server.listen(0, "127.0.0.1", res));
const base = `http://localhost:${server.address().port}`;

const stored = (await createPasskey({ origin: base, rpId: "localhost", challenge: "AAAAAAAAAAAAAAAAAAAAAA", userHandle: "dXNlcg", userName: "me@example.com", userDisplayName: "Me", algs: [-7] })).stored;

async function open(browser, path) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const log = { reqs: [], picks: 0, cancels: [], errors: [] };
  page.on("pageerror", (e) => log.errors.push(String(e)));
  const pendingReq = new Map();
  await page.exposeFunction("__bg", async (msg) => {
    if (msg.req) {
      log.reqs.push(msg.req);
      pendingReq.set(msg.seq, msg.req);
      return [{ seq: msg.seq, offer: { locked: false, count: 1 } }];
    }
    if (msg.pick) {
      log.picks++;
      const req = pendingReq.get(msg.seq);
      const a = await getAssertion(stored, { origin: base, rpId: "localhost", challenge: req.challenge });
      return [{ seq: msg.seq, ok: true, result: a }];
    }
    if (msg.cancel) log.cancels.push(msg.seq);
    return [];
  });
  await page.addInitScript(() => {
    // the browser's own conditional get: never answers unless the test says so; records the abort
    window.__orig = { calls: [], aborted: false };
    navigator.credentials.get = (o) => {
      window.__orig.calls.push(o && o.mediation);
      return new Promise((res, rej) => {
        window.__orig.resolve = () => res({ id: "browser-own", type: "public-key", __own: true, response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1) } });
        o && o.signal && o.signal.addEventListener("abort", () => { window.__orig.aborted = true; rej(new DOMException("aborted", "AbortError")); });
      });
    };
    // a fake extension port: postMessage → the test's background; its replies come back on onMessage
    const connect = () => {
      const ls = [];
      const port = {
        postMessage: (m) => void window.__bg(m).then((rs) => rs.forEach((r) => ls.forEach((cb) => cb(r)))),
        onMessage: { addListener: (cb) => ls.push(cb) },
        onDisconnect: { addListener: () => {} },
        disconnect: () => {},
      };
      return port;
    };
    Object.defineProperty(window, "chrome", { value: { runtime: { connect, id: "x" } }, configurable: true, writable: true });
  });
  await page.addInitScript({ content: pageJs });
  await page.addInitScript({ content: bridgeJs });
  await page.goto(`${base}${path}`);
  await page.waitForTimeout(400);
  return { ctx, page, log };
}

const suggestion = (page) =>
  page.evaluate(() => {
    const h = document.querySelector("cap-security-suggestion");
    if (!h || h.style.display === "none") return null;
    const r = h.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2, top: r.top, w: r.width, h: r.height };
  });

const browser = await chromium.launch();
try {
  // ---- the vault's passkey wins ----
  {
    const { ctx, page, log } = await open(browser, "/");
    ok(log.reqs.length === 1 && log.reqs[0].conditional === true && log.reqs[0].rpId === "localhost", "the conditional request reaches the background as conditional");
    ok((await page.evaluate(() => window.__orig.calls)).join() === "conditional", "the browser's own conditional request runs side by side");
    ok(log.picks === 0, "1. opening the page opens no approval window (nothing picked)");
    ok((await suggestion(page)) === null, "no suggestion before the username field has focus");
    await page.click("#user");
    const s = await suggestion(page);
    const field = await page.locator("#user").boundingBox();
    ok(!!s && s.top >= field.y + field.height - 1, "the suggestion shows under the username field on focus");
    if (shots) await page.screenshot({ path: join(shots, "conditional-en-1280.png") });
    // a page script cannot click it: the root is closed and only a trusted click counts
    const reach = await page.evaluate(() => document.querySelector("cap-security-suggestion").shadowRoot);
    ok(reach === null, "the page cannot reach the suggestion's button (closed shadow root)");
    ok(log.picks === 0, "still nothing picked before the click");
    await page.mouse.click(s.x, s.y);
    await page.waitForFunction(() => window.result || window.failed, null, { timeout: 5000 });
    const r = await page.evaluate(() => window.result);
    ok(log.picks === 1, "2. the click asks the background for the approval window once");
    ok(!!r && r.id === stored.credentialId && !r.own, "2. the page's get resolves with the vault's passkey");
    const cd = JSON.parse(Buffer.from(r.clientDataJSON, "base64").toString());
    ok(cd.type === "webauthn.get" && cd.origin === base && b64u(cd.challenge).toString() === "challenge-challenge-challenge-1666", "2. client data: get, this origin, the page's challenge");
    const pub = createPublicKey(createPrivateKey({ key: b64u(stored.privateKey), format: "der", type: "pkcs8" }));
    const signed = Buffer.concat([Buffer.from(r.authenticatorData, "base64"), createHash("sha256").update(Buffer.from(r.clientDataJSON, "base64")).digest()]);
    ok(verify("sha256", signed, pub, Buffer.from(r.signature, "base64")), "2. the signature verifies with the passkey's public key");
    ok(await page.evaluate(() => window.__orig.aborted), "3. the browser's own request was stopped (AbortSignal fired)");
    ok((await suggestion(page)) === null, "the suggestion is gone after use");
    ok(log.errors.length === 0, `no page errors ${log.errors.join(" ")}`);
    await ctx.close();
  }
  // ---- the browser's own passkey wins: ours is cancelled ----
  {
    const { ctx, page, log } = await open(browser, "/ja");
    await page.click("#user");
    const label = await page.evaluate(() => document.querySelector("cap-security-suggestion") && getComputedStyle(document.querySelector("cap-security-suggestion")).display);
    ok(label === "block", "the suggestion shows on the Japanese page too");
    if (shots) {
      await page.screenshot({ path: join(shots, "conditional-ja-1280.png") });
      await page.setViewportSize({ width: 390, height: 760 });
      await page.click("h1");
      await page.click("#user");
      await page.screenshot({ path: join(shots, "conditional-ja-390.png") });
    }
    await page.evaluate(() => window.__orig.resolve());
    await page.waitForFunction(() => window.result || window.failed, null, { timeout: 5000 });
    ok((await page.evaluate(() => window.result.own)) === true, "the browser's own answer reaches the page");
    await page.waitForTimeout(200);
    ok(log.cancels.length === 1 && log.picks === 0, "ours is cancelled at the background (no window)");
    ok((await suggestion(page)) === null, "and the suggestion is withdrawn");
    await ctx.close();
  }
} finally {
  await browser.close();
  server.close();
}
if (failures) {
  console.log(`${failures} failed`);
  process.exit(1);
}
console.log("all passed");
