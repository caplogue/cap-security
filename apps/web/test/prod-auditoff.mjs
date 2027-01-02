// #5728 / #5768: the activity log switch (Security > Signed-in devices) on a deployed instance.
// The local run is auditlog.mjs.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key with accounts, invites> \
//   CLOUDFLARE_API_TOKEN=… CLOUDFLARE_ACCOUNT_ID=… node apps/web/test/prod-auditoff.mjs
//
// One throwaway account (@example.test): the log is on by default; turned off with the master password,
// a sign-in adds no row while a failed sign-in still does; turned back on, both switches are in the log.
// The rows are counted in the instance's D1 (read only, this account's rows alone: wrangler d1 execute
// --remote), so the run needs the Cloudflare token. The account deletes itself at the end.
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { base, chromium, cleanup, deleteSelf, finish, ok, register, watch } from "./prod-lib.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const db = process.env.AUDIT_DB || "cap-security";
if (!process.env.CLOUDFLARE_API_TOKEN) throw new Error("set CLOUDFLARE_API_TOKEN (the rows are counted in D1)");
const sql = (q) =>
  JSON.parse(execFileSync(process.execPath, [wrangler, "d1", "execute", db, "--remote", "--json", "--command", q], { cwd: serverDir, env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 }))[0].results;

const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prodaudit", problems, acct);
  const p = acct.page;
  if (!/^prodaudit-\d+@example\.test$/.test(acct.email)) throw new Error("unexpected email");
  const mine = `(SELECT id FROM account WHERE email = '${acct.email}')`;
  const kinds = () => sql(`SELECT kind FROM audit WHERE account_id = ${mine} ORDER BY rowid`).map((r) => r.kind);
  const count = (k) => kinds().filter((x) => x === k).length;
  const signIn = async (password, tag) => {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" });
    const page = await ctx.newPage();
    watch(page, tag, []);
    let status = 0;
    page.on("response", (r) => {
      if (new URL(r.url()).pathname === "/api/login" && r.request().method() === "POST") status = r.status();
    });
    await page.goto(base + "/");
    await page.locator('input[type="email"]').fill(acct.email);
    await page.locator('input[type="password"]').first().fill(password);
    await page.locator('button[type="submit"]').first().click();
    for (let i = 0; i < 120 && !status; i++) await page.waitForTimeout(500);
    await page.waitForTimeout(1500);
    await ctx.close();
    return status;
  };

  await p.goto(`${base}/security/devices`);
  const st = p.getByTestId("audit-status");
  await st.filter({ hasText: /\S/ }).waitFor({ timeout: 30_000 });
  ok((await st.innerText()).startsWith("On"), `on by default (${await st.innerText()})`);
  ok(/your own protection is weaker/.test(await p.getByTestId("audit-effect").innerText()), "the screen says what turning it off weakens");

  // while on: a sign-in is written
  const login0 = count("login");
  const s0 = await signIn(acct.master, "on-signin");
  const login1 = count("login");
  ok(s0 === 200 && login1 === login0 + 1, `on: a sign-in adds a row (POST /api/login ${s0}; login rows ${login0} -> ${login1})`);

  await p.locator('input[name="audit-master"]').fill(acct.master);
  await p.getByTestId("audit-toggle").click();
  await st.filter({ hasText: /^Off/ }).waitFor({ timeout: 30_000 });
  ok(sql(`SELECT audit_off FROM account WHERE id = ${mine}`)[0]?.audit_off === 1, "turned off on the server");

  const s1 = await signIn(acct.master, "off-signin");
  const login2 = count("login");
  ok(s1 === 200 && login2 === login1, `off: a sign-in adds no row (POST /api/login ${s1}; login rows ${login1} -> ${login2})`);
  const fail0 = count("login_fail");
  const s2 = await signIn(`wrong ${Date.now()} password`, "off-fail");
  const fail1 = count("login_fail");
  ok(s2 >= 400 && fail1 === fail0 + 1, `off: a failed sign-in is still written (POST /api/login ${s2}; login_fail rows ${fail0} -> ${fail1})`);

  await p.reload();
  await st.filter({ hasText: /^Off/ }).waitFor({ timeout: 30_000 });
  await p.locator('input[name="audit-master"]').fill(acct.master);
  await p.getByTestId("audit-toggle").click();
  await st.filter({ hasText: /^On/ }).waitFor({ timeout: 30_000 });
  ok(sql(`SELECT audit_off FROM account WHERE id = ${mine}`)[0]?.audit_off === 0, "back on");
  const sw = kinds().filter((k) => k.startsWith("audit_"));
  ok(sw.join(",") === "audit_off,audit_on", `both switches are in the log (${sw.join(",")})`);

  await p.getByRole("link", { name: "Items", exact: true }).first().click().catch(() => {});
  await deleteSelf(acct);
  ok(sql(`SELECT COUNT(*) AS n FROM account WHERE email = '${acct.email}'`)[0].n === 0, "the throwaway account deleted itself (no row left in account)");
  const bad = problems.filter((x) => !/status of 40[13]/.test(x));
  ok(bad.length === 0, `no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `audit switch: ${String(e?.message ?? e).split("\n")[0]}`);
} finally {
  await cleanup(acct);
  await browser.close();
}
finish();
