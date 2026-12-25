// #3234: the owner's lending mark on a shared vault's page is read back from the server (GET /api/vaults/:id/lend).
//   BASE=http://127.0.0.1:8787 PERSIST=<its --persist-to dir> node apps/web/test/loan-mark-shots.mjs [DIR]
// Makes a Business owner (@example.test, Business put in the local D1: no admin call grants it) and a shared vault.
// At PC 1280 and phone 390 in ja: without a mark the form is empty and "貸し出しをやめる" is not there; the owner
// saves a name and a length; in a fresh sign-in (a new browser context) the form shows them and offers to stop.
// No page error, no sideways overflow. Local dev only: the account stays in that local D1.
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const { CapClient } = await import("@cap/core");

const base = (process.env.BASE ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const persist = process.env.PERSIST ?? "";
if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(base) || !persist) throw new Error("local dev only: set PERSIST (and BASE http://127.0.0.1:…)");
const shots = process.argv[2] ?? "";
if (shots) mkdirSync(shots, { recursive: true });
const serverDir = join(import.meta.dirname, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const sql = (q) => execFileSync(process.execPath, [wrangler, "d1", "execute", "DB", "-c", join(serverDir, "wrangler.test.local.jsonc"), "--local", "--persist-to", persist, "--json", "--command", q], { cwd: serverDir, env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" });
const real = globalThis.fetch;
globalThis.fetch = (input, init = {}) => {
  const headers = new Headers(init.headers);
  const b = crypto.getRandomValues(new Uint8Array(3));
  if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", `10.${b[0]}.${b[1]}.${b[2]}`);
  return real(input, { ...init, headers });
};

let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const VIEW = { pc: { width: 1280, height: 900 }, phone: { width: 390, height: 844 } };
const browser = await chromium.launch();
try {
  for (const tag of ["pc", "phone"]) {
    const email = `loanmark-${tag}-${Date.now()}@example.test`, master = `loan mark ${crypto.randomUUID()}`;
    const c = new CapClient(base);
    await c.register(email, master);
    await c.login(email, master);
    const now = Date.now();
    sql(`INSERT INTO account_plan (account_id, plan, status, period_end, customer_id, seats, created_at, updated_at) VALUES ('${c.accountId}', 'business', 'active', ${now + 30 * 864e5}, 'cus_loanmark', 5, ${now}, ${now})`);
    const vault = await c.createSharedVault();
    const open = async (step) => {
      const ctx = await browser.newContext({ viewport: VIEW[tag], locale: "ja-JP", ...(tag === "phone" ? { isMobile: true, hasTouch: true } : {}) });
      await ctx.addInitScript(() => { try { localStorage.setItem("cap.lang", "ja"); } catch {} });
      const p = await ctx.newPage();
      const errors = [];
      p.on("pageerror", (e) => errors.push(String(e)));
      await p.goto(base + "/");
      await p.locator("input[type=email]").first().fill(email);
      await p.locator("input[type=password]").first().fill(master);
      await p.locator("form button[type=submit]").first().click();
      await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
      await p.evaluate((id) => { history.pushState(null, "", `/sharing/vaults/${id}`); dispatchEvent(new PopStateEvent("popstate")); }, vault);
      await p.getByTestId("lend-save").waitFor({ timeout: 30_000 });
      const done = async () => {
        await p.getByTestId("owner-loans").scrollIntoViewIfNeeded();
        const over = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        ok(over <= 0, `${tag} ${step}: no sideways overflow (${over})`);
        ok(errors.length === 0, `${tag} ${step}: no page error${errors.length ? " (" + errors[0].slice(0, 100) + ")" : ""}`);
        if (shots) await p.screenshot({ path: join(shots, `${tag}-${step}.png`) });
        await ctx.close();
      };
      return { p, done };
    };

    // 1. no mark yet: empty name, the default 60, no "stop lending"
    {
      const { p, done } = await open("unmarked");
      ok((await p.locator("input[name=lend-label]").inputValue()) === "" && (await p.locator("input[name=lend-max]").inputValue()) === "60", `${tag}: without a mark the form is empty (60 minutes)`);
      ok((await p.getByTestId("lend-off").count()) === 0, `${tag}: without a mark "stop lending" is not offered`);
      await p.locator("input[name=lend-label]").fill("本番サーバーの root");
      await p.locator("input[name=lend-max]").fill("45");
      await p.getByTestId("lend-save").click();
      await p.getByTestId("lend-off").waitFor({ timeout: 20_000 });
      ok(true, `${tag}: after saving, "stop lending" appears`);
      await done();
    }
    const m = await c.lendMark(vault);
    ok(m?.label === "本番サーバーの root" && m?.max_minutes === 45, `${tag}: the server holds the saved mark`);
    // 2. a fresh sign-in shows the saved name and length, and offers to stop
    {
      const { p, done } = await open("marked");
      await p.waitForFunction(() => document.querySelector("input[name=lend-label]")?.value === "本番サーバーの root", null, { timeout: 20_000 });
      ok((await p.locator("input[name=lend-max]").inputValue()) === "45", `${tag}: reopened, the form shows the name and 45 minutes`);
      ok((await p.getByTestId("lend-off").count()) === 1, `${tag}: reopened, "stop lending" is offered`);
      await done();
    }
  }
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).split("\n").slice(0, 3).join(" | ")}`);
} finally {
  await browser.close();
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
