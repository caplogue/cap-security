// #2325 (#2321 on the real instance): a big Bitwarden CSV imported from the web page, in batches.
//   BASE=https://vault.example.com ADMIN_TOKEN=<test-smoke> node apps/web/test/prod-import-batch.mjs [DIR] [--rows 1500]
// 1) PC 1280 and phone 390 (ja): import N rows, photograph "取り込んでいます… n / N" and the line under the form,
//    time it (must be under 5 minutes), count POST /api/items/batch and PUT /api/items/*, then a second device
//    (node) syncs and sees N items.
// 2) PC: import 300 rows, close the tab after the 2nd batch's manifest, open again: the items that went in
//    (a multiple of 100) are listed and no rollback band shows.
// Throwaway accounts (@example.test, operator invite), deleted at the end with the test- admin key.
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import "./selftest.mjs";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const { CapClient } = await import("@cap/core");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const args = process.argv.slice(2);
const ri = args.indexOf("--rows");
const ROWS = ri >= 0 ? Number(args.splice(ri, 2)[1]) : 1500;
const shots = args[0] ?? "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const adminCall = (method, path, body) =>
  fetch(base + path, { method, headers: { authorization: `Bearer ${admin}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });

// the same rows as apps/server/test/import-batch.test.ts bitwardenCsv(n)
const csv = (n) => {
  let out = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
  for (let i = 0; i < n; i++) out += `,,login,Site ${i},,,,https://s${i}.example.com,user${i}@example.test,pw-${i}-${crypto.randomUUID()},\n`;
  return out;
};

const made = [];
const account = async (tag) => {
  const inv = await adminCall("POST", "/api/admin/invites", { ttl_seconds: 3600, note: `#2325 import ${tag} (deleted with its account)` });
  if (inv.status !== 201) throw new Error(`invite ${inv.status}`);
  const email = `prodimp-${tag}-${Date.now()}@example.test`;
  const master = `prod import batch ${crypto.randomUUID()}`;
  const c = new CapClient(base);
  c.bindSessions = true;
  const reg = await c.register(email, master, undefined, (await inv.json()).code);
  made.push(reg.accountId);
  return { email, master };
};
// a second device: sign in from node and count what the server lists (manifest checked by the client)
const countOnServer = async ({ email, master }) => {
  const c = new CapClient(base);
  c.bindSessions = true;
  await c.login(email, master);
  const s = await c.sync();
  return { items: s.items.length, titles: new Set(s.items.map((i) => i.body?.title)).size };
};

const VIEW = { pc: { width: 1280, height: 860 }, phone: { width: 390, height: 844 } };
const open = async (browser, tag, acct) => {
  const ctx = await browser.newContext({ viewport: VIEW[tag], locale: "ja-JP", ...(tag === "phone" ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}) });
  await ctx.addInitScript(() => { try { localStorage.setItem("cap.lang", "ja"); } catch {} });
  const p = await ctx.newPage();
  const errors = [], net = { batch: 0, put: 0, manifest: 0 };
  p.on("pageerror", (e) => errors.push(String(e)));
  p.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  p.on("dialog", (d) => d.accept());
  p.on("request", (r) => {
    const path = new URL(r.url()).pathname;
    if (r.method() === "POST" && path === "/api/items/batch") net.batch++;
    if (r.method() === "PUT" && path.startsWith("/api/items/")) net.put++;
    if (r.method() === "PUT" && path === "/api/manifest") net.manifest++;
  });
  await p.goto(base + "/");
  await p.locator("input[type=email]").first().fill(acct.email);
  await p.locator("input[type=password]").first().fill(acct.master);
  await p.locator("form button[type=submit]").first().click();
  await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
  return { ctx, p, errors, net };
};
const toImport = async (p) => {
  await p.evaluate(() => { history.pushState(null, "", "/security/import"); dispatchEvent(new PopStateEvent("popstate")); });
  await p.locator('input[name="import-file"]').waitFor({ timeout: 30_000 });
};
const toItems = async (p) => {
  await p.evaluate(() => { history.pushState(null, "", "/"); dispatchEvent(new PopStateEvent("popstate")); });
  await p.getByTestId("items").waitFor({ timeout: 60_000 });
};

const browser = await chromium.launch();
try {
  // ---------- 1) N rows, PC and phone ----------
  for (const tag of ["pc", "phone"]) {
    const acct = await account(tag);
    const { ctx, p, errors, net } = await open(browser, tag, acct);
    await toImport(p);
    await p.locator('input[name="import-file"]').setInputFiles({ name: "bitwarden_export.csv", mimeType: "text/csv", buffer: Buffer.from(csv(ROWS)) });
    const btn = p.locator('form:has(input[name="import-file"]) button[type=submit]');
    const t0 = Date.now();
    await btn.click();
    // mid-way: the button and the line under the form say n / all
    const mid = new RegExp(`取り込んでいます… ([1-9]\\d*) / ${ROWS}`);
    await p.waitForFunction((src) => new RegExp(src).test(document.querySelector('form:has(input[name="import-file"]) button[type=submit]')?.textContent ?? ""), mid.source, { timeout: 120_000 });
    const btnText = (await btn.textContent()) ?? "";
    const line = (await p.getByTestId("import-progress").textContent()) ?? "";
    ok(mid.test(btnText), `${tag}: the button says "${btnText}"`);
    ok(new RegExp(`^${ROWS} 件のうち \\d+ 件を取り込みました（\\d+%）… (残り約 \\d+ 分|残り 1 分足らず)$`).test(line), `${tag}: the line under the form says "${line}"`);
    if (shots) await p.screenshot({ path: join(shots, `${tag}-ja-importing.png`), fullPage: tag === "phone" });
    const done = p.locator('p.notice[role=status]').filter({ hasText: `${ROWS}` });
    await done.waitFor({ timeout: 5 * 60_000 });
    const secs = (Date.now() - t0) / 1000;
    const doneText = ((await done.textContent()) ?? "").trim();
    ok(secs < 300, `${tag}: ${ROWS} rows imported in ${secs.toFixed(1)} s ("${doneText}")`);
    ok(await p.getByTestId("import-progress").isHidden(), `${tag}: the progress line is gone when done`);
    ok(net.batch === Math.ceil(ROWS / 100) && net.put === 0, `${tag}: POST /api/items/batch ${net.batch}×, PUT /api/items/* ${net.put}×, PUT /api/manifest ${net.manifest}×`);
    if (shots) await p.screenshot({ path: join(shots, `${tag}-ja-imported.png`), fullPage: tag === "phone" });
    const over = await p.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    ok(!over, `${tag}: no sideways overflow`);
    await toItems(p);
    const listed = await p.getByTestId("items").locator(":scope > li").count();
    console.log(`      ${tag}: the items list on the page shows ${listed} rows`);
    const srv = await countOnServer(acct);
    ok(srv.items === ROWS && srv.titles === ROWS, `${tag}: a second device lists ${srv.items} items (${srv.titles} titles)`);
    ok(errors.length === 0, `${tag}: no console error${errors.length ? " (" + errors[0].slice(0, 100) + ")" : ""}`);
    await ctx.close();
  }

  // ---------- 2) 300 rows, the tab closed after the 2nd batch ----------
  {
    const acct = await account("close");
    const { ctx, p, net } = await open(browser, "pc", acct);
    await toImport(p);
    await p.locator('input[name="import-file"]').setInputFiles({ name: "bitwarden_export.csv", mimeType: "text/csv", buffer: Buffer.from(csv(300)) });
    let manifests = 0;
    const second = new Promise((res) => p.on("response", (r) => {
      if (r.request().method() === "PUT" && new URL(r.url()).pathname === "/api/manifest" && ++manifests === 2) res();
    }));
    await p.locator('form:has(input[name="import-file"]) button[type=submit]').click();
    await Promise.race([second, new Promise((_, rej) => setTimeout(() => rej(new Error("no 2nd manifest in 120 s")), 120_000))]);
    await ctx.close(); // the tab goes away mid-import
    console.log(`      close: closed after ${net.batch} batch(es), ${manifests} manifest(s)`);
    const again = await open(browser, "pc", acct);
    await toItems(again.p);
    await again.p.waitForTimeout(3000);
    const band = await again.p.getByTestId("rollback-band").count();
    const listed = await again.p.getByTestId("items").locator(":scope > li").count();
    const srv = await countOnServer(acct);
    ok(srv.items > 0 && srv.items < 300 && srv.items % 100 === 0, `close: the items that went in are listed (${srv.items} on the server, ${listed} rows on the page)`);
    ok(band === 0, "close: no rollback band after opening again");
    ok(again.errors.length === 0, `close: no console error${again.errors.length ? " (" + again.errors[0].slice(0, 100) + ")" : ""}`);
    if (shots) await again.p.screenshot({ path: join(shots, "pc-ja-after-close.png") });
    await again.ctx.close();
  }
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).split("\n").slice(0, 3).join(" | ")}`);
} finally {
  await browser.close();
  for (const id of made) {
    const r = await adminCall("DELETE", `/api/admin/accounts/${encodeURIComponent(id)}`);
    ok(r.status === 200, `throwaway account deleted (${r.status})`);
  }
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
