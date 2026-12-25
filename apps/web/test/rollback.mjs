// 監査 T-10: a server that hands back an older copy of the vault, in a real
// browser (Playwright + Chromium) against the real Worker (wrangler dev,
// temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/rollback.mjs [--shots DIR]
//
// At PC (1280) and phone (390) width: the vault is signed after each write and
// the verified seq is kept in IndexedDB; when the server later serves an older
// (correctly signed) copy, a red band at the top says so, writing is refused
// without reaching the server, the band is translated, and locking removes it.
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

const persist = mkdtempSync(join(tmpdir(), "cap-rollback-"));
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
// A stand-in in front of the real Worker (page.route) plays the server that
// hands back an older, correctly signed copy of the vault.
const browser = await chromium.launch();
const master = "correct horse battery staple 42";
try {
  for (const width of [1280, 390]) {
    const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: "en-US" });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && errors.push(m.text()));
    // /api/sync from the start: the last answer is kept; while `serveOld` is set the kept one is served instead
    let kept = null;
    let serveOld = false;
    let writes = 0;
    await page.route("**/api/sync?since=0*", async (route) => {
      if (serveOld && kept) return route.fulfill({ status: 200, contentType: "application/json", body: kept });
      const r = await route.fetch();
      const body = await r.text();
      if (!serveOld) kept = body;
      return route.fulfill({ response: r, body });
    });
    page.on("request", (r) => serveOld && /\/api\/(items|manifest)/.test(r.url()) && r.method() !== "GET" && writes++);

    const me = `rollback-${width}-${Date.now()}@example.test`;
    await page.goto(base + "/");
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

    const newItem = async (title) => {
      await page.getByRole("button", { name: "New item" }).click();
      await page.getByLabel("Title").fill(title);
      await page.locator('input[name="item-password"]').fill(`pw-${title}`);
      await page.getByRole("button", { name: "Save" }).click();
    };
    const relock = async () => {
      await page.getByTestId("shell-lock").first().click();
      await page.getByRole("button", { name: "Unlock", exact: true }).waitFor();
      await page.locator('input[type="password"]').fill(master);
      await page.getByRole("button", { name: "Unlock", exact: true }).click();
    };
    const band = page.getByTestId("rollback-band");

    // one item, then a full sync: that answer (a correct copy, signed at seq 1) is kept
    await newItem("First");
    await page.getByRole("button", { name: /First/ }).waitFor();
    await relock();
    await page.getByRole("button", { name: /First/ }).waitFor({ timeout: 60_000 });
    ok(/"manifest":\{"seq":1,/.test(kept ?? ""), `${width} the server signs the vault after the first write`);
    ok(!(await band.isVisible()), `${width} no band while the server answers as it should`);

    // a second item: the vault moves on to seq 2 (this browser keeps that in IndexedDB)
    await newItem("Second");
    await page.getByRole("button", { name: /Second/ }).waitFor();
    const seen = await page.evaluate(() => new Promise((res) => {
      const r = indexedDB.open("cap-manifests");
      r.onsuccess = () => {
        const g = r.result.transaction("seqs").objectStore("seqs").getAll();
        g.onsuccess = () => { res(g.result); r.result.close(); };
      };
    }));
    ok(JSON.stringify(seen) === "[2]", `${width} the verified seq is kept in IndexedDB (${JSON.stringify(seen)})`);

    // the server now hands back the older copy
    serveOld = true;
    await relock();
    await band.waitFor({ timeout: 60_000 });
    const text = (await band.textContent()) ?? "";
    ok(/The server returned an older state\. Writing is stopped\./.test(text), `${width} the band says the server returned an older state and writing is stopped`);
    ok((await band.getAttribute("role")) === "alert", `${width} the band is an alert`);
    const box = await band.boundingBox();
    ok(!!box && box.y <= 1 && box.width >= width - 20, `${width} the band runs across the top of the page`);
    const top = await page.locator(".top").first().boundingBox();
    ok(!!box && !!top && top.y >= box.y + box.height - 1, `${width} the band does not cover the top bar (band ${box?.height}px, bar at ${top?.y}px)`);
    ok((await page.getByRole("button", { name: /First|Second/ }).count()) === 0, `${width} nothing from the older copy is shown as the vault`);
    if (shots) await page.screenshot({ path: join(shots, `${width}-rollback-en.png`), fullPage: false });

    // writing is stopped: saving an item fails where it was tried and nothing reaches the server
    await newItem("Third");
    await page.getByRole("alert").filter({ hasText: /Writing is stopped/ }).nth(1).waitFor({ timeout: 30_000 });
    ok(writes === 0, `${width} no write reached the server after the rollback (${writes})`);

    // in Japanese, in place
    await page.getByRole("button", { name: "Cancel" }).click().catch(() => {});
    const sel = page.locator("footer.lang select");
    if (await sel.count()) {
      await sel.selectOption("ja");
      await page.waitForFunction(() => /サーバーが古い状態を返しました。書き込みを止めています。/.test(document.querySelector("[data-testid=rollback-band]")?.textContent ?? ""));
      ok(true, `${width} the band is in Japanese after switching the language`);
      if (shots) await page.screenshot({ path: join(shots, `${width}-rollback-ja.png`), fullPage: false });
      await sel.selectOption("en");
    } else ok(false, `${width} the language switch is on the page`);

    // locking takes the band away
    serveOld = false;
    await page.getByTestId("shell-lock").first().click();
    await page.getByRole("button", { name: "Unlock", exact: true }).waitFor();
    ok(!(await band.count()), `${width} locking takes the band away`);

    ok(errors.length === 0, `${width} no JS errors${errors.length ? ": " + errors.join(" | ") : ""}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  // Windows keeps the files locked for a moment after wrangler is killed
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall rollback checks passed");
process.exit(failures ? 1 : 0);
