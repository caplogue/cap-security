// #2329: Security → Connect an AI in a real browser against the real Worker (wrangler dev, local D1).
//   npm run build -w @cap/web && node apps/web/test/ai-connect.mjs [--shots DIR]
//   live: BASE=https://vault.example.com ADMIN_TOKEN=<test-smoke> node apps/web/test/ai-connect.mjs --shots DIR
// Checks: approve each write is the default and its settings hold no secret; Automatic makes a service account
// that writes only the chosen shared vault and shows settings with its token once; switching back deletes it.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient, aiConnection } from "../../../packages/core/src/index.ts";

const require = createRequire(import.meta.url);
const { chromium, devices } = require("playwright");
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

// BASE + ADMIN_TOKEN (#2330): run against a live instance instead of wrangler dev. A throwaway @example.test
// account is registered with an operator invite and deleted (with its vaults and service accounts) at the end.
const live = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (live && !admin) throw new Error("BASE needs ADMIN_TOKEN (operator invite for the throwaway account)");
const adminCall = (method, path, body) =>
  fetch(live + path, { method, headers: { authorization: `Bearer ${admin}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
let child = null;
let base = live;
if (!live) {
  const persist = mkdtempSync(join(tmpdir(), "cap-ai-"));
  execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
  const port = 22000 + Math.floor(Math.random() * 2000);
  child = spawn(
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
  base = `http://localhost:${port}`;
  for (const deadline = Date.now() + 90_000; ; ) {
    try {
      if ((await fetch(`${base}/api/health`)).ok) break;
    } catch {}
    if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

const email = `ai-${Date.now()}@example.test`;
const master = live ? `ai connect ${crypto.randomUUID()}` : "correct horse battery staple 42";
const owner = new CapClient(base);
let accountId = "";
if (live) {
  owner.bindSessions = true;
  const inv = await adminCall("POST", "/api/admin/invites", { ttl_seconds: 3600, note: "#2330 ai-connect (deleted with its account)" });
  if (inv.status !== 201) throw new Error(`invite ${inv.status}`);
  accountId = (await owner.register(email, master, undefined, (await inv.json()).code)).accountId;
} else await owner.register(email, master);
await owner.login(email, master);

const browser = await chromium.launch();
try {
  for (const [label, opts] of [["pc", { viewport: { width: 1280, height: 900 } }], ["phone", { ...devices["Pixel 7"] }]]) {
    const ctx = await browser.newContext(opts);
    const page = await ctx.newPage();
    const problems = [];
    page.on("pageerror", (e) => problems.push(String(e)));
    page.on("dialog", (d) => d.accept());
    if (label === "phone") await page.addInitScript(() => localStorage.setItem("cap.lang", "ja"));
    await page.goto(base + "/");
    await page.locator('input[type="email"]').first().fill(email);
    await page.locator('input[type="password"]').first().fill(master);
    await page.locator('input[type="password"]').first().press("Enter");
    await page.getByTestId("account-menu").waitFor({ timeout: 60_000 });
    await page.evaluate(() => {
      history.pushState({}, "", "/security/ai");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    const sec = page.getByTestId("ai-connect");
    await sec.waitFor({ timeout: 20_000 });
    await page.getByTestId("ai-mode-now").locator("strong").waitFor();

    if (label === "pc") {
      ok((await page.getByTestId("ai-mode-approve").isChecked()) && (await page.getByTestId("ai-mode-now").innerText()).includes("approve each write"), "pc: approve each write is the default");
      const ap = await page.getByTestId("ai-settings-approve").innerText();
      ok(ap.includes('"command": "cap-mcp"') && !ap.includes("CAP_SERVICE_TOKEN"), "approve: MCP settings with no secret");
      // #3363: the sign-in is not "once": it ends after 12 hours without use
      const steps = await page.getByTestId("ai-panel-approve").innerText();
      ok(!/sign in once/i.test(steps) && steps.includes("12 hours without use"), "approve: says when the cap login ends (no \"sign in once\")");
      // #4616: the secrets choice (default clipboard) changes --secrets in the settings
      const argsOf = async (id) => JSON.parse(await page.getByTestId(id).innerText()).mcpServers["cap-security"].args ?? [];
      ok((await page.getByTestId("ai-secrets-clipboard").isChecked()) && (await argsOf("ai-settings-approve")).join(" ") === "--secrets clipboard", "secrets: clipboard is the default and in the settings");
      ok((await page.getByTestId("ai-secrets").innerText()).includes("master password"), "secrets: confirm says it asks for the master password");
      await page.getByTestId("ai-secrets-confirm").check();
      ok((await argsOf("ai-settings-approve")).join(" ") === "--secrets confirm", "secrets: choosing confirm puts --secrets confirm");
      await page.getByTestId("ai-secrets-off").check();
      ok((await argsOf("ai-settings-approve")).join(" ") === "--secrets off", "secrets: choosing off puts --secrets off");
      if (shots) await page.screenshot({ path: join(shots, "ai-approve-pc.png"), fullPage: true });
      await page.getByTestId("ai-secrets-clipboard").check();

      await page.getByTestId("ai-mode-auto").check();
      ok(await page.getByTestId("ai-panel-auto").isVisible(), "choosing Automatic shows its panel");
      await page.getByRole("button", { name: "Create a shared vault" }).click();
      const box = page.getByTestId("ai-vaults").locator('input[type="checkbox"]').first();
      await box.waitFor();
      if (!(await box.isChecked())) await box.check();
      await page.locator('input[name="ai-label"]').fill("laptop");
      await page.locator('input[name="ai-master"]').fill(master);
      await page.getByTestId("ai-use-auto").click();
      const auto = await page.getByTestId("ai-settings-auto").innerText({ timeout: 60_000 });
      const cfg = JSON.parse(auto);
      const token = cfg.mcpServers["cap-security"].env.CAP_SERVICE_TOKEN;
      await page.getByTestId("ai-secrets-off").check();
      ok((await argsOf("ai-settings-auto")).join(" ") === "--secrets off" && JSON.parse(await page.getByTestId("ai-settings-auto").innerText()).mcpServers["cap-security"].env.CAP_SERVICE_TOKEN === token, "secrets: the shown automatic settings follow the choice and keep the token");
      await page.getByTestId("ai-secrets-clipboard").check();
      ok(typeof token === "string" && token.length > 20, "automatic: settings carry the new service account token");
      ok((await page.getByTestId("ai-mode-now").innerText()).includes("automatic") && (await page.getByTestId("ai-writable").count()) === 1, "status says automatic with the one vault");
      const c = aiConnection(await owner.serviceAccounts());
      await owner.reloadVaults();
      const vid = owner.vaults().find((v) => v.kind === "shared")?.id;
      ok(c.mode === "auto" && c.accounts.length === 1 && c.accounts[0].name === "AI (local MCP): laptop" && c.writable.join() === vid, "server: one AI service account, write on the chosen vault only");
      // the token opens that vault and nothing else
      const sa = new CapClient(base);
      await sa.loginService(token);
      ok(sa.vaults().map((v) => v.id).join() === vid, "the token opens only the chosen vault (not the personal vault)");
      await sa.logout().catch(() => {});
      if (shots) await page.screenshot({ path: join(shots, "ai-auto-pc.png"), fullPage: true });

      // the token is shown once: after reload of the page it is gone
      await page.getByRole("button", { name: "Done" }).click();
      ok((await page.getByTestId("ai-settings-auto").count()) === 0, "Done hides the token");
      await page.getByTestId("ai-mode-approve").check();
      await page.getByTestId("ai-use-approve").click();
      await page.getByTestId("ai-mode-now").filter({ hasText: "approve each write" }).waitFor({ timeout: 30_000 });
      ok(aiConnection(await owner.serviceAccounts()).mode === "approve", "switching back deletes the AI service account");
      // turn automatic on again for the phone screenshot
      await page.getByTestId("ai-mode-auto").check();
      await page.getByTestId("ai-vaults").locator('input[type="checkbox"]').first().check();
      await page.locator('input[name="ai-master"]').fill(master);
      await page.getByTestId("ai-use-auto").click();
      await page.getByTestId("ai-settings-auto").waitFor({ timeout: 60_000 });
    } else {
      ok((await page.getByTestId("ai-mode-auto").isChecked()) && (await sec.innerText()).includes("いま：自動"), "phone (ja): the current choice is automatic, in Japanese");
      if (shots) await page.screenshot({ path: join(shots, "ai-auto-phone-ja.png"), fullPage: true });
      await page.getByTestId("ai-mode-approve").check();
      if (shots) await page.screenshot({ path: join(shots, "ai-approve-phone-ja.png"), fullPage: true });
      const w = await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1);
      ok(w, "phone: no sideways scroll");
      ok((await page.getByTestId("ai-secrets").innerText()).includes("毎回マスターパスワード"), "phone (ja): the secrets choice is in Japanese");
      const ja = await page.getByTestId("ai-panel-approve").innerText();
      ok(!ja.includes("一度サインイン") && ja.includes("12 時間使わないか"), "phone (ja): says when the cap login ends");
    }
    // #3363: the remote MCP page says who can use the URL (a Bearer key in settings, not a browser's connector box)
    await page.evaluate(() => {
      history.pushState({}, "", "/security/agents");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    const who = page.getByTestId("mcp-remote-who");
    await who.waitFor({ timeout: 20_000 });
    const whoText = await who.innerText();
    ok(label === "pc" ? whoText.includes("Bearer token") && whoText.includes("Add connector") : whoText.includes("コネクタを追加"), `${label}: remote MCP says who the URL is for`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: remote MCP page has no sideways scroll`);
    if (shots) await page.screenshot({ path: join(shots, `mcp-remote-${label}.png`), fullPage: true });
    ok(!problems.length, `${label}: no page errors ${problems.join(" | ")}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  if (child) child.kill();
  if (live && accountId) {
    for (const a of await owner.serviceAccounts().catch(() => [])) await owner.deleteServiceAccount?.(a.id).catch(() => {});
    const r = await adminCall("DELETE", `/api/admin/accounts/${encodeURIComponent(accountId)}`);
    ok(r.status === 200, `throwaway account deleted (${r.status})`);
  }
}
console.log(failures ? `\n${failures} failure(s)` : "\nall passed");
process.exit(failures ? 1 : 0);
