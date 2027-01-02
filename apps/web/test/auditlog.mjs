// #5728 (EU CRA Annex I (2)(l)): the activity log switch on Security > Signed-in devices, in a real browser
// (Playwright + Chromium) against the real Worker (wrangler dev, temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/auditlog.mjs [--shots DIR]
//
// - on by default, and the screen says what turning it off weakens (English at PC width, Japanese at phone width)
// - off with the master password: the server's account.audit_off is 1; back on: 0; both switches are in the log
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient, newId } from "../../../packages/core/src/index.ts";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const persist = mkdtempSync(join(tmpdir(), "cap-auditlog-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 * 1024 * 1024 });
const sql = (q) =>
  JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", q], { cwd: serverDir, env, encoding: "utf8" }))[0].results;
const port = 24000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com",
    ...["CLOUD", "FREE_PREMIUM_DAYS", "EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]),
    "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
// "localhost", not an IP: WebAuthn needs a domain as RP ID
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}

const master = "correct horse battery staple 42";
const email = `auditlog-${Date.now()}@example.test`;
const title = "Audit Log Bank";
{
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  await c.putItem(newId(), 0, { title, username: "alice", password: "s3cret" });
}
const accountSql = `(SELECT id FROM account WHERE email = '${email}')`;
const browser = await chromium.launch();
try {
  for (const [width, lang] of [[1280, "en-US"], [390, "ja-JP"]]) {
    const ctx = await browser.newContext({ viewport: { width, height: 900 }, locale: lang });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("dialog", (d) => d.accept());
    await page.goto(base + "/");
    await page.locator('input[type="email"]').fill(email);
    await page.locator('input[type="password"]').first().fill(master);
    await page.locator('button[type="submit"]').first().click();
    await page.getByTestId("items").getByText(title).waitFor({ timeout: 90_000 });
    await page.goto(`${base}/security/devices`);
    const sec = page.getByTestId("audit-section");
    await sec.waitFor({ timeout: 30_000 });
    await page.getByTestId("audit-status").filter({ hasText: /\S/ }).waitFor({ timeout: 30_000 });
    const effect = await page.getByTestId("audit-effect").innerText();
    ok(lang === "en-US" ? /your own protection is weaker/.test(effect) : /守りが弱く/.test(effect), `${width}: the screen says what turning it off weakens (${effect.slice(0, 40)}…)`);
    const on0 = await page.getByTestId("audit-status").innerText();
    ok(lang === "en-US" ? on0.startsWith("On") : on0.startsWith("記録中"), `${width}: on by default (${on0})`);
    if (shots) await sec.screenshot({ path: join(shots, `${width}-audit-on.png`) });
    await page.locator('input[name="audit-master"]').fill(master);
    await page.getByTestId("audit-toggle").click();
    await page.getByTestId("audit-status").filter({ hasText: lang === "en-US" ? /^Off/ : /^停止中/ }).waitFor({ timeout: 30_000 });
    ok(sql(`SELECT audit_off FROM account WHERE id = ${accountSql}`)[0].audit_off === 1, `${width}: turned off on the server`);
    if (shots) await sec.screenshot({ path: join(shots, `${width}-audit-off.png`) });
    if (shots) await page.screenshot({ path: join(shots, `${width}-devices-page.png`), fullPage: true });
    await page.locator('input[name="audit-master"]').fill(master);
    await page.getByTestId("audit-toggle").click();
    await page.getByTestId("audit-status").filter({ hasText: lang === "en-US" ? /^On/ : /^記録中/ }).waitFor({ timeout: 30_000 });
    ok(sql(`SELECT audit_off FROM account WHERE id = ${accountSql}`)[0].audit_off === 0, `${width}: back on`);
    const kinds = sql(`SELECT kind FROM audit WHERE account_id = ${accountSql} AND kind LIKE 'audit_%' ORDER BY rowid`).map((r) => r.kind);
    ok(kinds.slice(-2).join(",") === "audit_off,audit_on", `${width}: both switches are in the log (${kinds.join(",")})`);
    ok(!errors.length, `${width}: no page errors ${errors.join(" | ")}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  try {
    rmSync(persist, { recursive: true, force: true });
  } catch {}
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
