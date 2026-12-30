// #3646 the switch "Notify me on this device" inside the Android app (its WebView has no Web Push), in Chromium with
// a stand-in for the app's window.CAPPush (PushBridge.java), against the real Worker (wrangler dev, temporary D1,
// a service account made for the run as FCM_SA; nothing is sent through FCM).
//
//   npm run build -w @cap/web && node apps/web/test/push-app.mjs [--shots DIR]
//
// At PC (1280) and phone (390) width: with the bridge the switch shows (no service worker or PushManager used),
// "on" saves the app's token and keys (push_app), "off" removes them; a build without Firebase ("unavailable")
// shows no switch; the server refuses malformed tokens and keys. The real FCM delivery and the notification are
// checked on the emulator (the 【PC】 task of #3646).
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

// a service account made for the run (the routes only read it; this test never sends through FCM)
const rsa = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"]);
const pemOf = (kind, b64) => [`-----BEGIN ${kind}-----`, b64, `-----END ${kind}-----`, ""].join("\n");
const pem = pemOf("PRIVATE KEY", Buffer.from(await crypto.subtle.exportKey("pkcs8", rsa.privateKey)).toString("base64"));
const fcmSa = JSON.stringify({ type: "service_account", project_id: "cap-push-test", client_email: "push@cap-push-test.iam.gserviceaccount.com", private_key: pem });
const persist = mkdtempSync(join(tmpdir(), "cap-push-app-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `FCM_SA:${fcmSa}`,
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



const rows = () => JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", "SELECT fcm_token, p256dh, auth FROM push_app"], { cwd: serverDir, env, encoding: "utf8", maxBuffer: 64 << 20 }))[0].results;

const core = await import("../../../packages/core/src/index.ts");
const { CapClient } = core;
const browser = await chromium.launch();
const master = "correct horse battery staple 42";
const pub = new Uint8Array(await crypto.subtle.exportKey("raw", (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])).publicKey));
const keys = { p256dh: Buffer.from(pub).toString("base64url"), auth: randomBytes(16).toString("base64url") };

// the app's bridge as PushBridge.java answers ({op} -> {on, sub} | {error}); `mode` "unavailable" = no Firebase
const bridge = ({ keys, mode, token }) => {
  // kept across reloads, as the app keeps it (Push.java prefs)
  const store = { get on() { return localStorage.getItem("test.push.on") === "1"; }, set on(v) { localStorage.setItem("test.push.on", v ? "1" : ""); } };
  const listeners = [];
  window.__pushOps = [];
  window.CAPPush = {
    addEventListener: (_t, f) => listeners.push(f),
    postMessage: (m) => {
      const { op } = JSON.parse(m);
      window.__pushOps.push(op);
      let a;
      if (mode === "unavailable") a = { error: "unavailable" };
      else if (op === "state") a = store.on ? { on: true, sub: { token, keys } } : {};
      else if (op === "on") (store.on = true), (a = { on: true, sub: { token, keys } });
      else if (op === "off") (store.on = false), (a = { sub: { token } });
      setTimeout(() => listeners.forEach((f) => f({ data: JSON.stringify(a) })), 20);
    },
  };
};

try {
  for (const [width, height] of [[1280, 860], [390, 844]]) {
    const token = `app-token-${width}:${randomBytes(12).toString("base64url")}`;
    const ctx = await browser.newContext({ viewport: { width, height }, locale: "en-US", deviceScaleFactor: 1 });
    await ctx.addInitScript(bridge, { keys, mode: "app", token });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && errors.push(m.text()));

    const me = `push-app-${width}-${Date.now()}@example.test`;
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

    await page.goto(base + "/security/devices");
    const section = page.getByTestId("push-section");
    await section.waitFor({ state: "visible", timeout: 15_000 });
    const toggle = page.getByTestId("push-toggle");
    ok((await toggle.textContent()) === "Notify me on this device", `${width} in the app the devices page offers notifications`);
    ok(/Off for this device/.test((await page.getByTestId("push-status").textContent()) ?? ""), `${width} it says it is off`);
    await toggle.click();
    await page.getByText("On for this device.").waitFor({ timeout: 10_000 });
    ok((await toggle.textContent()) === "Turn off notifications", `${width} turned on through the app`);
    const saved = rows().filter((r) => r.fcm_token === token);
    ok(saved.length === 1 && saved[0].p256dh === keys.p256dh && saved[0].auth === keys.auth, `${width} the server saved the app's token and keys`);
    ok((await page.evaluate(() => window.__pushOps)).join(",") === "state,on", `${width} the page asked the app (state, on), not the browser's PushManager`);
    const box = await section.boundingBox();
    ok(!!box && box.x >= 0 && box.x + box.width <= width + 1, `${width} the section fits the width`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${width} no sideways scrolling`);
    if (shots) await page.screenshot({ path: join(shots, `push-app-on-${width}.png`), fullPage: true });
    // opened again: still on, and saved again (one row)
    await page.reload();
    await page.getByText("On for this device.").waitFor({ timeout: 15_000 }).catch(() => {});
    ok(/On for this device/.test((await page.getByTestId("push-status").textContent().catch(() => "")) ?? "") && rows().filter((r) => r.fcm_token === token).length === 1, `${width} opened again it is on, one row`);
    await page.getByTestId("push-toggle").click();
    await page.getByText("Off for this device.").waitFor({ timeout: 10_000 });
    ok(rows().filter((r) => r.fcm_token === token).length === 0, `${width} turned off: the server removed it`);

    // the server: malformed tokens and keys refused, no session refused
    const c = new CapClient(base);
    await c.login(me, master);
    ok((await c.pushAppOn()) === true, `${width} the server says it sends to the app`);
    const post = async (body, auth = true) => (await fetch(`${base}/api/push/app/subscribe`, { method: "POST", headers: { "content-type": "application/json", origin: base, ...(auth ? { authorization: `Bearer ${c.token}` } : {}) }, body: JSON.stringify(body) })).status;
    ok((await post({ token: "short", keys })) === 400, `${width} a malformed token is refused`);
    ok((await post({ token: "has spaces in the token 0123456789", keys })) === 400, `${width} a token with other characters is refused`);
    ok((await post({ token, keys: { p256dh: keys.p256dh, auth: "short" } })) === 400, `${width} a malformed key is refused`);
    ok((await post({ token, keys }, false)) === 401, `${width} no session: 401`);
    ok(errors.length === 0, `${width} no errors in the page${errors.length ? ": " + errors.join(" | ") : ""}`);
    await ctx.close();

    // a build of the app without Firebase: no switch (and the browser's Web Push is not offered inside the app)
    const ctx2 = await browser.newContext({ viewport: { width, height }, locale: "en-US", deviceScaleFactor: 1 });
    await ctx2.addInitScript(bridge, { keys, mode: "unavailable", token });
    const p2 = await ctx2.newPage();
    await p2.goto(base + "/");
    await p2.getByLabel("Email").fill(me).catch(async () => {
      await p2.getByRole("button", { name: "Sign in" }).first().click();
      await p2.getByLabel("Email").fill(me);
    });
    await p2.getByLabel("Master password", { exact: true }).fill(master);
    await p2.getByRole("button", { name: /^(Sign in|Unlock)$/ }).last().click();
    await p2.getByRole("button", { name: "New item" }).waitFor({ timeout: 60_000 });
    await p2.goto(base + "/security/devices");
    await p2.waitForTimeout(2500);
    ok(!(await p2.getByTestId("push-section").isVisible()), `${width} an app without Firebase shows no switch`);
    await ctx2.close();
  }
} finally {
  await browser.close();
  child.kill();
  rmSync(persist, { recursive: true, force: true });
}
console.log(failures ? `${failures} FAILED` : "all passed");
process.exit(failures ? 1 : 0);
