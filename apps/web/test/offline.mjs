// Installable web vault and the offline copy (v0.17), in a real browser
// (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/offline.mjs [--shots DIR]
//
// At PC (1280) and phone (390) width: the manifest and service worker are
// served; the offline copy is off by default, holds no plaintext, opens with
// the master password with the network cut, makes no request, keeps changes
// made there (ciphertext only) and sends them at the next online sign-in
// (v0.23), follows the next sync, and is deleted on request.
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

const persist = mkdtempSync(join(tmpdir(), "cap-a11y-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open",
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
const browser = await chromium.launch();
const email = `offline-${Date.now()}@example.test`;
const master = "correct horse battery staple 42";
const secret = "pa55-for-the-train";
const report = [];
try {
  for (const width of [1280, 390]) {
    const ctx = await browser.newContext({ viewport: { width, height: 860 } });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && !/Failed to load resource|ERR_INTERNET_DISCONNECTED/.test(m.text()) && errors.push(m.text()));
    const me = `${width}-${email}`;
    await page.goto(base + "/");
    await page.getByRole("heading").first().waitFor();

    // installable: manifest and icons are served, the service worker takes control
    const pwa = await page.evaluate(async () => {
      const link = document.querySelector('link[rel="manifest"]')?.getAttribute("href");
      const m = link ? await (await fetch(link)).json() : null;
      const icons = m ? await Promise.all(m.icons.map(async (i) => (await fetch(i.src)).ok)) : [];
      const reg = await navigator.serviceWorker.ready;
      return { name: m?.name, display: m?.display, icons, scope: reg.scope, active: !!reg.active };
    });
    ok(pwa.name === "CAP SECURITY" && pwa.display === "standalone", `${width} manifest: name and standalone display`);
    ok(pwa.icons.length >= 2 && pwa.icons.every(Boolean), `${width} manifest icons are served`);
    ok(pwa.active && pwa.scope === base + "/", `${width} service worker is active for the whole vault`);

    // register and add an item
    await page.getByRole("button", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(me);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    // audit T-12: a new vault gets a device key by default; this flow uses the password alone
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Train bank");
    await page.getByLabel("Username").fill("alice");
    await page.locator('input[name="item-password"]').fill(secret);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: /Train bank/ }).waitFor();

    // off by default; turn it on in Your data → Offline copy (in the account menu)
    await page.evaluate(() => {
      history.pushState(null, "", "/account/offline");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await page.getByTestId("offline-state").filter({ hasText: /\w/ }).waitFor();
    ok((await page.getByTestId("offline-state").textContent()) === "Off.", `${width} offline copy is off by default`);
    await page.getByRole("button", { name: "Keep an offline copy on this device" }).click();
    await page.getByTestId("offline-state").filter({ hasText: /^On\./ }).waitFor();
    ok(true, `${width} offline copy turned on`);

    // what is stored is ciphertext only
    const stored = await page.evaluate(
      () =>
        new Promise((res, rej) => {
          const r = indexedDB.open("cap-offline");
          r.onsuccess = () => {
            const g = r.result.transaction("snapshots").objectStore("snapshots").get(location.origin);
            g.onsuccess = () => res(JSON.stringify(g.result));
            g.onerror = () => rej(g.error);
          };
          r.onerror = () => rej(r.error);
        }),
    );
    ok(!!stored && stored.includes('"wrapped_vk"'), `${width} the copy is in IndexedDB`);
    ok(![secret, "Train bank", "alice", master].some((p) => stored.includes(p)), `${width} the copy holds no plaintext and no password`);

    // ---- offline ----
    await ctx.setOffline(true);
    await page.reload();
    await page.getByTestId("offline").waitFor({ timeout: 20_000 });
    ok(true, `${width} with no network the page opens from the service worker and offers the offline copy`);
    if (shots) await page.screenshot({ path: join(shots, `${width}-offline-unlock.png`), fullPage: true });
    await page.getByLabel("Master password").fill("not the password at all");
    await page.getByRole("button", { name: "Open offline copy" }).click();
    await page.getByRole("alert").filter({ hasText: /wrong master password/i }).waitFor({ timeout: 60_000 });
    ok(true, `${width} a wrong password does not open the copy`);
    const api = [];
    page.on("request", (r) => r.url().includes("/api/") && api.push(r.method() + " " + r.url()));
    await page.getByLabel("Master password").fill(master);
    await page.getByRole("button", { name: "Open offline copy" }).click();
    await page.getByRole("button", { name: /Train bank/ }).waitFor({ timeout: 60_000 });
    ok(true, `${width} the master password opens the copy offline and lists the item`);
    ok(/sent when you sign in online/.test((await page.getByTestId("offline-note").textContent()) ?? ""), `${width} offline: the list says changes are sent at the next online sign-in`);
    if (shots) await page.screenshot({ path: join(shots, `${width}-offline-list.png`), fullPage: true });
    await page.getByRole("button", { name: /Train bank/ }).click();
    ok((await page.locator('input[name="item-password"]').inputValue()) === secret, `${width} offline: the password reads correctly`);
    if (shots) await page.screenshot({ path: join(shots, `${width}-offline-item.png`), fullPage: true });
    // change it and add a new item, all offline (v0.23)
    const offlinePw = "offline-changed-" + randomBytes(4).toString("hex");
    await page.locator('input[name="item-password"]').fill(offlinePw);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Made offline");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: /Made offline/ }).waitFor();
    ok(/2 changes/.test((await page.getByTestId("offline-note").textContent()) ?? ""), `${width} offline: an edit and a new item wait on this device (2 changes)`);
    await page.waitForTimeout(500);
    const waiting = await page.evaluate(
      () =>
        new Promise((res, rej) => {
          const r = indexedDB.open("cap-offline");
          r.onsuccess = () => {
            const g = r.result.transaction("snapshots").objectStore("snapshots").get(location.origin);
            g.onsuccess = () => res(JSON.stringify(g.result));
            g.onerror = () => rej(g.error);
          };
          r.onerror = () => rej(r.error);
        }),
    );
    ok(waiting.includes('"pending"') && ![offlinePw, "Made offline"].some((p) => waiting.includes(p)), `${width} offline: the waiting changes are saved in the copy, as ciphertext only`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(overflow <= 0, `${width} offline: no horizontal scroll`);
    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByTestId("offline").waitFor();
    ok(true, `${width} Lock goes back to the offline unlock screen`);
    ok(/2 changes/.test((await page.getByTestId("offline-waiting").textContent()) ?? ""), `${width} the unlock screen says 2 changes are waiting`);
    ok(api.length === 0, `${width} the offline copy made no request to the server${api.length ? " — " + api.join(", ") : ""}`);

    // ---- back online: sign in, add an item; the copy follows ----
    await ctx.setOffline(false);
    await page.reload();
    await page.getByRole("button", { name: "Open the offline copy" }).waitFor();
    ok(true, `${width} online: the sign-in screen links the offline copy`);
    await page.getByLabel("Email").fill(me);
    await page.getByLabel("Master password").fill(master);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.getByTestId("offline-sent").waitFor({ timeout: 60_000 });
    ok(/2 changes made offline were sent/.test((await page.getByTestId("offline-sent").textContent()) ?? ""), `${width} online sign-in sends the 2 waiting changes and says so`);
    if (shots) await page.screenshot({ path: join(shots, `${width}-offline-sent.png`), fullPage: true });
    await page.getByRole("button", { name: /Made offline/ }).waitFor();
    await page.getByRole("button", { name: /Train bank/ }).click();
    ok((await page.locator('input[name="item-password"]').inputValue()) === offlinePw, `${width} the edit made offline is on the server`);
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Second site");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: /Second site/ }).waitFor();
    await page.waitForTimeout(1500);
    await ctx.setOffline(true);
    await page.reload();
    await page.getByLabel("Master password").fill(master);
    await page.getByRole("button", { name: "Open offline copy" }).click();
    await page.getByRole("button", { name: /Second site/ }).waitFor({ timeout: 60_000 });
    ok(true, `${width} the copy was refreshed by the next sync`);
    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByRole("button", { name: "Delete the offline copy" }).click();
    await page.getByRole("button", { name: "Open the offline copy" }).waitFor({ state: "hidden" });
    const left = await page.evaluate(
      () =>
        new Promise((res) => {
          const r = indexedDB.open("cap-offline");
          r.onsuccess = () => {
            const g = r.result.transaction("snapshots").objectStore("snapshots").get(location.origin);
            g.onsuccess = () => res(g.result ?? null);
          };
        }),
    );
    ok(left === null, `${width} "Delete the offline copy" removes it from the device`);
    ok(errors.length === 0, `${width} no page errors${errors.length ? " — " + errors.join(" | ") : ""}`);
    await ctx.close();
  }
} catch (e) {
  failures++;
  console.log("FAIL ", e);
} finally {
  await browser.close();
  child.kill();
  // workerd can still hold the folder for a moment after kill (EPERM on Windows)
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `${failures} failure(s)` : "offline: all passed");
process.exit(failures ? 1 : 0);
