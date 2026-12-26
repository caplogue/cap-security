// #2312 (#2303 on the real instance): the plan page in Japanese shows the operator line from the hosted
// edition's own strings (apps/web/src/cloud/locales.json), not the English source.
//   BASE=https://vault.example.com ADMIN_TOKEN=<test-smoke> EXPECT=<the ja operator line> node apps/web/test/prod-plan-ja.mjs [DIR]
// A throwaway account (@example.test, operator invite) opens the Premium page, then the plan page, at PC 1280
// and phone 390 in ja: the legal line reads EXPECT, has the three links, no console error. Deleted at the end.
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
const EXPECT = process.env.EXPECT ?? "";
if (!base || !admin || !EXPECT) throw new Error("set BASE, ADMIN_TOKEN and EXPECT");
const shots = process.argv[2] ?? "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const adminCall = (method, path, body) =>
  fetch(base + path, { method, headers: { authorization: `Bearer ${admin}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });

const VIEW = { pc: { width: 1280, height: 860 }, phone: { width: 390, height: 844 } };
const made = [];
const browser = await chromium.launch();
try {
  const inv = await adminCall("POST", "/api/admin/invites", { ttl_seconds: 3600, note: "#2312 plan ja (deleted with its account)" });
  if (inv.status !== 201) throw new Error(`invite ${inv.status}`);
  const email = `prodplan-${Date.now()}@example.test`;
  const master = `prod plan ja ${crypto.randomUUID()}`;
  const c = new CapClient(base);
  c.bindSessions = true;
  made.push((await c.register(email, master, undefined, (await inv.json()).code)).accountId);

  for (const tag of ["pc", "phone"]) {
    const ctx = await browser.newContext({ viewport: VIEW[tag], locale: "ja-JP", ...(tag === "phone" ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}) });
    await ctx.addInitScript(() => { try { localStorage.setItem("cap.lang", "ja"); } catch {} });
    const p = await ctx.newPage();
    const errors = [];
    p.on("pageerror", (e) => errors.push(String(e)));
    p.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
    await p.goto(base + "/");
    await p.locator("input[type=email]").first().fill(email);
    await p.locator("input[type=password]").first().fill(master);
    await p.locator("form button[type=submit]").first().click();
    await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
    await p.getByTestId("band-aliases").first().click();
    await p.getByTestId("premium").waitFor({ timeout: 30_000 });
    await p.getByTestId("premium-plan").click();
    await p.getByTestId("plan").waitFor({ timeout: 30_000 });
    const legal = p.getByTestId("plan-legal");
    await legal.waitFor({ timeout: 15_000 });
    const text = ((await legal.textContent()) ?? "").trim();
    ok(text.startsWith(EXPECT), `${tag}: the legal line reads "${text.slice(0, 60)}"`);
    ok(!/Operated by/.test(text), `${tag}: no English operator line`);
    ok((await legal.locator("a").count()) === 3, `${tag}: three links (terms, notice, privacy)`);
    ok(errors.length === 0, `${tag}: no console error${errors.length ? " (" + errors[0].slice(0, 100) + ")" : ""}`);
    if (shots) { await legal.scrollIntoViewIfNeeded(); await p.screenshot({ path: join(shots, `${tag}-ja-plan.png`) }); }
    await ctx.close();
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
