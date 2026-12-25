// #3370 (点検書 F-2・H-1): in the Android app the vault page hands files to the app (window.CAPSave, SaveBridge.java)
// instead of a blob: download, which a WebView cannot follow; the recovery code can also be copied. In a real browser
// (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1), with the app's bridges stood in for:
//
//   npm run build -w @cap/web && node apps/web/test/android-save.mjs [--shots <dir>]
//
// - the recovery code's Download goes to CAPSave as {name, type, data}: the name is the file's, the data its bytes
// - the app's answer is said on the screen (saved / could not be saved), and Continue appears either way
// - a browser without the bridge still downloads the file
// - Copy puts the code on the clipboard (through CAPClip in the app)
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

const persist = mkdtempSync(join(tmpdir(), "cap-asave-"));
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
const master = "orchard velvet compass river 3370";
async function signUp(page, me) {
  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(me);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
}
try {
  for (const width of [1280, 390]) {
    for (const answer of ["ok", "failed"]) {
      const ctx = await browser.newContext({ viewport: { width, height: 900 } });
      await ctx.addInitScript((answer) => {
        const bridge = (name, reply) => {
          const ls = [];
          window[name] = {
            postMessage: (m) => {
              (window.__posted ??= []).push([name, m]);
              setTimeout(() => ls.forEach((f) => f({ data: reply(m) })), 50);
            },
            addEventListener: (t, f) => t === "message" && ls.push(f),
          };
        };
        bridge("CAPSave", () => answer);
        bridge("CAPClip", () => "ok");
      }, answer);
      const page = await ctx.newPage();
      const said = [];
      page.on("dialog", (d) => {
        said.push(d.message());
        void d.accept();
      });
      await signUp(page, `asave-${width}-${answer}-${randomBytes(3).toString("hex")}@example.com`);
      const code = (await page.getByTestId("recovery-code").textContent()).trim();
      await page.getByTestId("recovery-download").click();
      for (const until = Date.now() + 5000; !said.length && Date.now() < until; ) await new Promise((r) => setTimeout(r, 50));
      const posted = (await page.evaluate(() => window.__posted ?? [])).filter(([n]) => n === "CAPSave").map(([, m]) => JSON.parse(m));
      ok(posted.length === 1 && posted[0].name === "cap-security-recovery-code.txt" && posted[0].type.startsWith("text/plain"), `${width}px ${answer}: the file goes to the app with its name and type`);
      const text = Buffer.from(posted[0]?.data ?? "", "base64").toString("utf8");
      ok(text.includes(code) && text.includes("\r\n"), `${width}px ${answer}: the data is the file's bytes (the code is in it)`);
      ok(answer === "ok" ? /Saved in Downloads: cap-security-recovery-code\.txt/.test(said[0] ?? "") : /could not be saved/.test(said[0] ?? ""), `${width}px ${answer}: the screen says what happened (${said[0]})`);
      ok(await page.getByRole("button", { name: "Continue" }).isVisible(), `${width}px ${answer}: Continue appears`);
      await page.getByTestId("recovery-copy").click();
      await page.getByTestId("recovery-copy").filter({ hasText: "Copied" }).waitFor({ timeout: 5000 });
      const clip = (await page.evaluate(() => window.__posted ?? [])).filter(([n]) => n === "CAPClip").map(([, m]) => JSON.parse(m).copy);
      ok(clip.length === 1 && clip[0] === code, `${width}px ${answer}: Copy hands the code to the app's clipboard bridge`);
      if (shots && answer === "ok") await page.screenshot({ path: join(shots, `android-save-${width}.png`), fullPage: true });
      await ctx.close();
    }
    // a browser: the file is downloaded as before
    const ctx = await browser.newContext({ viewport: { width, height: 900 }, acceptDownloads: true });
    const page = await ctx.newPage();
    await signUp(page, `asave-${width}-web-${randomBytes(3).toString("hex")}@example.com`);
    const [dl] = await Promise.all([page.waitForEvent("download", { timeout: 10_000 }), page.getByTestId("recovery-download").click()]);
    ok(dl.suggestedFilename() === "cap-security-recovery-code.txt", `${width}px browser: still a download (${dl.suggestedFilename()})`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
if (failures) {
  console.log(`${failures} failure(s)`);
  process.exit(1);
}
console.log("android-save: all passed");
