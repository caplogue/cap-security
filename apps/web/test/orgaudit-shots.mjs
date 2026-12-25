// #3126: the company's record (apps/web/src/cloud/orgaudit.ts) against a local cloud dev server.
//   BASE=http://127.0.0.1:8787 PERSIST=<its --persist-to dir> node apps/web/test/orgaudit-shots.mjs [DIR]
// Makes an owner and a member (@example.test), puts the owner on Business in the local D1 (there is no admin
// call that grants it), has the member join with a code, makes a lendable vault, asks and refuses a loan —
// so the record has rows. Then, in ja at PC 1280 and phone 390: the owner sees "会社の記録", opens it, filters
// by kind, reads more (none here), downloads the CSV; the member does not see it. No page error, no overflow.
// Local dev only: the accounts stay in that local D1.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const { CapClient } = await import("@cap/core");
const { cloudApi } = await import("@cap/core/cloud");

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
const pause = () => new Promise((r) => setTimeout(r, 1100));
const make = async (tag) => {
  const email = `orgaudit-${tag}-${Date.now()}@example.test`, master = `org audit ${crypto.randomUUID()}`;
  const c = new CapClient(base);
  await c.register(email, master);
  await c.login(email, master);
  return { c, email, master };
};

const owner = await make("owner");
const now = Date.now();
sql(`INSERT INTO account_plan (account_id, plan, status, period_end, customer_id, seats, created_at, updated_at) VALUES ('${owner.c.accountId}', 'business', 'active', ${now + 30 * 864e5}, 'cus_orgaudit', 5, ${now}, ${now})`);
const member = await make("staff");
const code = (await cloudApi(owner.c).familyInvite()).code;
await cloudApi(member.c).familyJoin(code);
const vault = await owner.c.createSharedVault();
await owner.c.setLendable(vault, "orgaudit: test server", 30);
await pause();
const loan = await member.c.requestLoan(vault, "orgaudit: check", 10);
await owner.c.denyLoan(loan.id);
const api = await cloudApi(owner.c).familyAudit();
ok(["family_invite", "family_join", "loan_lend", "loan_request", "loan_deny"].every((k) => api.events.some((e) => e.kind === k)), `the record has the 5 events (${api.events.map((e) => e.kind).join(",")})`);

const VIEW = { pc: { width: 1280, height: 900 }, phone: { width: 390, height: 844 } };
const browser = await chromium.launch();
try {
  for (const tag of ["pc", "phone"]) {
    for (const who of [owner, member]) {
      const ctx = await browser.newContext({ viewport: VIEW[tag], locale: "ja-JP", acceptDownloads: true, ...(tag === "phone" ? { isMobile: true, hasTouch: true } : {}) });
      await ctx.addInitScript(() => { try { localStorage.setItem("cap.lang", "ja"); } catch {} });
      const p = await ctx.newPage();
      const errors = [];
      p.on("pageerror", (e) => errors.push(String(e)));
      await p.goto(base + "/");
      await p.locator("input[type=email]").first().fill(who.email);
      await p.locator("input[type=password]").first().fill(who.master);
      await p.locator("form button[type=submit]").first().click();
      await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
      // the side menu's Account → Plan, without reloading (a reload locks the vault)
      await p.evaluate(() => { history.pushState(null, "", "/account/plan"); dispatchEvent(new PopStateEvent("popstate")); });
      await p.getByTestId("plan").waitFor({ timeout: 30_000 });
      await p.getByTestId("family").waitFor({ timeout: 30_000 });
      const name = who === owner ? "owner" : "member";
      const has = await p.getByTestId("orgaudit-open").count();
      if (who === member) {
        ok(has === 0, `${tag}: the member does not see the company record`);
      } else {
        ok(has === 1 && (await p.getByTestId("orgaudit-open").textContent())?.trim() === "会社の記録", `${tag}: the owner sees 「会社の記録」`);
        await p.getByTestId("orgaudit-open").click();
        await p.getByTestId("orgaudit-row").first().waitFor({ timeout: 20_000 });
        const rows = await p.getByTestId("orgaudit-row").count();
        ok(rows >= 5, `${tag}: ${rows} rows`);
        ok((await p.getByTestId("orgaudit-note").textContent())?.includes("個人の金庫"), `${tag}: the first line says a person's own vault is not shown`);
        await p.getByTestId("orgaudit-kind").selectOption("loan_deny");
        await p.getByTestId("orgaudit-show").click();
        await p.waitForFunction(() => document.querySelectorAll("[data-testid=orgaudit-row]").length === 1, null, { timeout: 15_000 });
        ok((await p.getByTestId("orgaudit-row").first().textContent())?.includes("貸し出しを断った"), `${tag}: the kind filter leaves the one refused loan (ja)`);
        const today = new Date().toISOString().slice(0, 10);
        await p.getByTestId("orgaudit-from").fill("2000-01-01");
        await p.getByTestId("orgaudit-to").fill("2000-01-02");
        await p.getByTestId("orgaudit-show").click();
        await p.getByTestId("orgaudit-empty").waitFor({ state: "visible", timeout: 15_000 });
        ok(true, `${tag}: a period with nothing shows the empty line`);
        await p.getByTestId("orgaudit-from").fill(today);
        await p.getByTestId("orgaudit-to").fill(today);
        await p.getByTestId("orgaudit-kind").selectOption("");
        await p.getByTestId("orgaudit-show").click();
        await p.waitForFunction(() => document.querySelectorAll("[data-testid=orgaudit-row]").length >= 5, null, { timeout: 15_000 });
        ok(await p.getByTestId("orgaudit-more").isHidden(), `${tag}: no "show more" when everything fits on a page`);
        const [dl] = await Promise.all([p.waitForEvent("download"), p.getByTestId("orgaudit-csv").click()]);
        const csv = readFileSync(await dl.path(), "utf8");
        ok(csv.startsWith("\uFEFF\"時刻\"") && csv.includes("loan_deny") && csv.trim().split("\r\n").length >= 6, `${tag}: the CSV downloads (${csv.trim().split("\r\n").length} lines, ${dl.suggestedFilename()})`);
        await p.getByTestId("orgaudit").scrollIntoViewIfNeeded();
      }
      const over = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      ok(over <= 0, `${tag} ${name}: no sideways overflow (${over})`);
      ok(errors.length === 0, `${tag} ${name}: no page error${errors.length ? " (" + errors[0].slice(0, 100) + ")" : ""}`);
      if (shots) await p.screenshot({ path: join(shots, `${tag}-${name}-orgaudit.png`), fullPage: tag === "phone" ? false : true });
      await ctx.close();
    }
  }
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).split("\n").slice(0, 3).join(" | ")}`);
} finally {
  await browser.close();
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
