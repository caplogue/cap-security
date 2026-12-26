// #1794: on the real instance, the Check screen lists an item whose site supports passkeys (from the daily
// passkey-sites list) and shows the data's credit. PC 1280 / phone 390 × en / ja, screenshots.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=... node apps/web/test/prod-passkey-shots.mjs DIR
// With ADMIN_TWO_PERSON=1 on the server (#1639), give a test- ADMIN_TOKENS key: only it deletes the test accounts (made in the last 24 hours) without a second approval.
//
// The account is a throwaway (@example.test) made with an operator invite and deleted at the end.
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
const shots = process.argv[2] ?? "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const adminCall = (method, path, body) =>
  fetch(base + path, { method, headers: { authorization: `Bearer ${admin}`, ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });

const list = await (await fetch(`${base}/api/passkey-sites`)).json();
ok(Object.keys(list.sites ?? {}).length >= 300 && typeof list.updated_at === "number", `passkey-sites: ${Object.keys(list.sites ?? {}).length} sites, updated_at ${list.updated_at}`);
const site = list.sites["github.com"] ? "github.com" : Object.keys(list.sites)[0];

let accountId = null;
const browser = await chromium.launch();
try {
  const inv = await adminCall("POST", "/api/admin/invites", { ttl_seconds: 3600, note: "prod-passkey-shots #1794 (deleted with its account)" });
  if (inv.status !== 201) throw new Error(`invite ${inv.status}`);
  const email = `prodpk-${Date.now()}@example.test`;
  const master = `prod passkey shots ${crypto.randomUUID()} ${Date.now()}`;
  const c = new CapClient(base);
  const reg = await c.register(email, master, undefined, (await inv.json()).code);
  accountId = reg.accountId;
  await c.login(email, master);
  await c.importItems([{ body: { title: "Passkey test site", username: "someone", password: "Zq8!vR2#mW7$kP4@xL9^", url: `https://${site}/login` } }]);

  for (const lang of ["en", "ja"]) {
    for (const [tag, viewport] of [["pc", { width: 1280, height: 860 }], ["phone", { width: 390, height: 844 }]]) {
      const ctx = await browser.newContext({ viewport, locale: lang === "ja" ? "ja-JP" : "en-US", ...(tag === "phone" ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}) });
      await ctx.addInitScript((l) => { try { localStorage.setItem("cap.lang", l); } catch {} }, lang);
      const p = await ctx.newPage();
      const errors = [];
      p.on("pageerror", (e) => errors.push(String(e)));
      p.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
      p.on("dialog", (d) => d.accept());
      await p.goto(base + "/");
      await p.locator("input[type=email]").first().fill(email);
      await p.locator("input[type=password]").first().fill(master);
      await p.locator("form button[type=submit]").first().click();
      await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
      await p.evaluate(() => { history.pushState(null, "", "/check"); dispatchEvent(new PopStateEvent("popstate")); });
      await p.getByTestId("passkey-offers").locator("li").first().waitFor({ timeout: 60_000 });
      const row = p.getByTestId("passkey-offers").locator("li", { hasText: "Passkey test site" });
      ok((await row.count()) === 1, `${lang} ${tag}: the item on ${site} is listed under passkeys`);
      const credit = p.getByTestId("passkey-credit");
      ok((await credit.getByText("2factorauth/passkeys").count()) === 1 && (await credit.getByRole("link", { name: "CC BY 4.0" }).count()) === 1, `${lang} ${tag}: credit 2factorauth/passkeys (CC BY 4.0)`);
      const over = await p.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      ok(!over, `${lang} ${tag}: no sideways overflow`);
      ok(errors.length === 0, `${lang} ${tag}: no console error${errors.length ? " (" + errors[0].slice(0, 80) + ")" : ""}`);
      console.log(`      section: ${((await p.getByTestId("passkey-section").textContent().catch(() => "")) ?? "").replace(/\s+/g, " ").slice(0, 160)}`);
      if (shots) {
        await p.getByTestId("passkey-section").scrollIntoViewIfNeeded().catch(() => {});
        await p.screenshot({ path: join(shots, `${tag}-${lang}-check.png`), fullPage: true });
      }
      await ctx.close();
    }
  }
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).split("\n").slice(0, 3).join(" | ")}`);
} finally {
  await browser.close();
  if (accountId) {
    const r = await adminCall("DELETE", `/api/admin/accounts/${encodeURIComponent(accountId)}`);
    ok(r.status === 200, `throwaway account deleted (${r.status})`);
  }
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
