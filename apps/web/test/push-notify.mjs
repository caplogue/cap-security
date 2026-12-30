// #2704 notifications of a computer's approval request (Web Push) in a real browser (Playwright + Chromium)
// against the real Worker (wrangler dev, temporary D1, a VAPID key made for the run).
//
//   npm run build -w @cap/web && node apps/web/test/push-notify.mjs [--shots DIR]
//
// At PC (1280) and phone (390) width: "Signed-in devices" shows the switch "Notify me on this device" when the
// server has a VAPID key; the server takes only push-service endpoints; a push delivered to the service worker
// (DevTools ServiceWorker.deliverPushMessage, as the push service would) shows a notification that names the
// computer and nothing else. Subscribing for real needs the browser's push service (not in headless Chromium):
// that is checked on a phone (the 【PC】 task of #2704).
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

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

const vapid = JSON.stringify(await crypto.subtle.exportKey("jwk", (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])).privateKey));
const persist = mkdtempSync(join(tmpdir(), "cap-push-notify-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `VAPID_KEY:${vapid}`,
    "--var", "ALIAS_DOMAIN:alias.example.com", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}


// ---------- the test ----------
const core = await import("../../../packages/core/src/index.ts");
const { CapClient } = core;
// the headless shell refuses every notification permission: the full Chromium (new headless) grants it
const browser = await chromium.launch({ channel: "chromium" });
const master = "correct horse battery staple 42";
try {
  for (const [width, height] of [[1280, 860], [390, 844]]) {
    // the phone width runs as Chrome on Android (#5134: the help about Chrome's warning shows there only)
    const android = width < 600;
    const ctx = await browser.newContext({ viewport: { width, height }, locale: "en-US", deviceScaleFactor: 1, permissions: ["notifications"], ...(android ? { userAgent: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36" } : {}) });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && errors.push(m.text()));

    const me = `push-${width}-${Date.now()}@example.test`;
    await page.goto(base + "/");
    await page.getByRole("button", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(me);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    // the welcome questions (hosted edition), when shown
    await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
    await page.getByRole("button", { name: "New item" }).waitFor();

    // the switch on "Signed-in devices"
    await page.goto(base + "/security/devices");
    const section = page.getByTestId("push-section");
    await section.waitFor({ state: "visible", timeout: 15_000 });
    ok((await page.getByTestId("push-toggle").textContent()) === "Notify me on this device", `${width} the devices page offers notifications on this device`);
    ok(/Off for this device/.test((await page.getByTestId("push-status").textContent()) ?? ""), `${width} it says it is off`);
    ok(/names only the computer/.test((await section.textContent()) ?? ""), `${width} it says what a notification holds`);
    const help = page.getByTestId("push-warn-help");
    ok((await help.isVisible()) === android, `${width} the help about Chrome's warning is ${android ? "shown on Android" : "not shown off Android"}`);
    if (android) ok(/Show notification/.test((await help.textContent()) ?? "") && /Always allow/.test((await help.textContent()) ?? ""), `${width} it names the two buttons`);
    const box = await section.boundingBox();
    ok(!!box && box.x >= 0 && box.x + box.width <= width + 1, `${width} the section fits the width`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${width} no sideways scrolling`);
    if (shots) await page.screenshot({ path: join(shots, `push-devices-${width}.png`), fullPage: true });

    // the server: the public key, and only push-service endpoints with well-formed keys
    const c = new CapClient(base);
    await c.login(me, master);
    ok(typeof (await c.pushKey()) === "string", `${width} the server gives its public VAPID key`);
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])).publicKey));
    const b64u = (u) => Buffer.from(u).toString("base64url");
    const keys = { p256dh: b64u(pub), auth: b64u(randomBytes(16)) };
    const refused = async (endpoint, k = keys) => (await fetch(`${base}/api/push/subscribe`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${c.token}`, origin: base }, body: JSON.stringify({ endpoint, keys: k }) })).status;
    ok((await refused("https://evil.example/push")) === 400, `${width} an endpoint on another host is refused`);
    ok((await refused("http://fcm.googleapis.com/fcm/send/x")) === 400, `${width} a plain-http endpoint is refused`);
    ok((await refused("https://fcm.googleapis.com/fcm/send/x", { p256dh: keys.p256dh, auth: "short" })) === 400, `${width} a malformed key is refused`);
    ok((await fetch(`${base}/api/push/subscribe`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status === 401, `${width} no session: 401`);

    // the service worker: a push from the push service shows a notification naming the computer only
    await page.goto(base + "/");
    await page.evaluate(() => navigator.serviceWorker.ready.then(() => true));
    const cdp = await ctx.newCDPSession(page);
    const regs = [];
    cdp.on("ServiceWorker.workerRegistrationUpdated", (e) => regs.push(...e.registrations));
    await cdp.send("ServiceWorker.enable");
    for (let i = 0; i < 50 && !regs.some((r) => !r.isDeleted); i++) await page.waitForTimeout(100);
    const reg = regs.find((r) => !r.isDeleted);
    ok(!!reg, `${width} the service worker is registered`);
    await cdp.send("ServiceWorker.deliverPushMessage", { origin: base, registrationId: reg.registrationId, data: JSON.stringify({ t: "approval", kind: "unlock", device: "office-pc" }) });
    let shown = [];
    for (let i = 0; i < 50 && !shown.length; i++) {
      await page.waitForTimeout(100);
      shown = await page.evaluate(() => navigator.serviceWorker.ready.then((r) => r.getNotifications()).then((l) => l.map((n) => ({ title: n.title, body: n.body, tag: n.tag }))));
    }
    ok(shown.length === 1 && shown[0].tag === "cap-approval", `${width} the push shows one notification`);
    // #5134 the words measured on a phone: the title is the product, the body the computer and the kind, no sentence
    ok(shown[0]?.title === "CAP SECURITY" && shown[0]?.body === "office-pc: unlock", `${width} it names the computer and what it asks (${shown[0]?.title} / ${shown[0]?.body})`);
    ok(!/confirm|check|open|please|確かめ|ください/i.test(`${shown[0]?.title} ${shown[0]?.body}`), `${width} no words that hurry the reader`);
    await cdp.send("ServiceWorker.deliverPushMessage", { origin: base, registrationId: reg.registrationId, data: JSON.stringify({ t: "approval", kind: "fill", device: "office-pc" }) });
    let fill = [];
    for (let i = 0; i < 50 && fill[0]?.body !== "office-pc: copy"; i++) {
      await page.waitForTimeout(100);
      fill = await page.evaluate(() => navigator.serviceWorker.ready.then((r) => r.getNotifications()).then((l) => l.map((n) => ({ title: n.title, body: n.body }))));
    }
    ok(fill.length === 1 && fill[0].body === "office-pc: copy", `${width} a copy request replaces it and says so`);
    ok(!/GitHub|password|correct horse/i.test(JSON.stringify(shown)), `${width} it holds no item, field or secret`);
    await cdp.send("ServiceWorker.deliverPushMessage", { origin: base, registrationId: reg.registrationId, data: JSON.stringify({ t: "other" }) });
    await page.waitForTimeout(500);
    const after = await page.evaluate(() => navigator.serviceWorker.ready.then((r) => r.getNotifications()).then((l) => l.length));
    ok(after === 1, `${width} a push of another kind shows nothing`);

    ok(errors.length === 0, `${width} no errors in the page${errors.length ? ": " + errors.join(" | ") : ""}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  // on Windows workerd lets go of the files a moment after the kill: a leftover temp folder must not hide the result
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `${failures} FAILED` : "all passed");
process.exit(failures ? 1 : 0);
