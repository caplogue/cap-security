// Screenshots of guarded open sign-up (v0.28): Turnstile on the form, the unconfirmed banner, the confirm page.
// Uses Cloudflare's published always-pass test keys (needs the network).
//   node apps/web/test/signup-shots.mjs DIR [ja]
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const shots = process.argv[2];
const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

const mails = [];
const relay = createServer((req, res) => {
  let raw = "";
  req.on("data", (d) => (raw += d));
  req.on("end", () => {
    mails.push({ path: req.url, body: JSON.parse(raw) });
    res.end("{}");
  });
});
await new Promise((r) => relay.listen(0, "127.0.0.1", r));
const relayBase = `http://127.0.0.1:${relay.address().port}`;

const persist = mkdtempSync(join(tmpdir(), "cap-gate-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe" });
const port = 22000 + Math.floor(Math.random() * 2000);
const base = `http://localhost:${port}`;
const child = spawn(process.execPath, [wrangler, "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
  ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "ONION_ORIGIN"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:relay.example.com",
  "--var", "ALIAS_SENDER:relay@mail.example.test", "--var", `RELAY_API_BASE:${relayBase}`, "--var", `PUBLIC_ORIGIN:${base}`, "--var", "EMAIL_VERIFY:1",
  "--var", "TURNSTILE_SITE_KEY:1x00000000000000000000AA", "--var", "TURNSTILE_SECRET:1x0000000000000000000000000000000AA",
  "--show-interactive-dev-session=false"], { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try { if ((await fetch(`${base}/api/health`)).ok) break; } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(log);
  await new Promise((r) => setTimeout(r, 500));
}

const lang = process.argv[3] === "ja" ? "ja" : "en";
const browser = await chromium.launch();
let failed = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failed++; };
try {
  for (const [w, h, tag] of [[1280, 860, "pc"], [390, 844, "phone"]]) {
    const page = await (await browser.newContext({ viewport: { width: w, height: h }, locale: lang === "ja" ? "ja-JP" : "en-US" })).newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const master = "correct horse battery staple 42";
    const email = `shots-${tag}-${Date.now()}@example.test`;
    await page.goto(base + "/");
    await page.getByRole("button", { name: lang === "ja" ? "アカウントを作る" : "Create an account" }).click();
    await page.locator("iframe.turnstile").waitFor();
    await page.locator("#email, input[type=email]").first().fill(email);
    const pws = page.locator("input[type=password]");
    await pws.nth(0).fill(master);
    await pws.nth(1).fill(master);
    await page.waitForTimeout(4000);
    await page.screenshot({ path: join(shots, `${tag}-${lang}-signup-check.png`), fullPage: true });
    await page.locator("form button[type=submit]").first().click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.locator("input[type=checkbox]").first().check();
    await page.locator("button.primary, button[type=submit]").last().click();
    const banner = page.getByTestId("email-unverified");
    await banner.waitFor({ timeout: 30_000 });
    ok(true, `${tag}: signed up through the check, banner shown`);
    await page.screenshot({ path: join(shots, `${tag}-${lang}-unverified.png`), fullPage: true });
    const link = /(http\S+verify-email\?t=\S+)/.exec(mails.filter((m) => m.body.to === email).at(-1).body.text)[1];
    const v = await page.context().newPage();
    await v.goto(link);
    await v.screenshot({ path: join(shots, `${tag}-email-verify.png`) });
    await v.locator("button[type=submit]").click();
    await v.getByText("Confirmed").first().waitFor();
    await banner.locator("button").nth(1).click();
    await banner.waitFor({ state: "detached", timeout: 15_000 });
    ok(true, `${tag}: confirmed, banner gone`);
    ok(errors.length === 0, `${tag}: no page errors ${errors.join(" ")}`);
  }
} finally {
  await browser.close();
  child.kill();
  if (process.platform === "win32") try { execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" }); } catch {}
  relay.close();
  rmSync(persist, { recursive: true, force: true });
}
console.log(failed ? `${failed} failed` : "signup shots: all passed");
process.exit(failed ? 1 : 0);
