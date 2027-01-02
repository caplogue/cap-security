// After a deploy: look at the real instance in a real browser, at PC and phone width.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=... node apps/web/test/prod-check.mjs --shots DIR
// Add PROMO_TOKEN=<an ADMIN_TOKENS key with the "pro" scope> to also make, refuse, use and revoke two 1-day promo codes (#1577).
// With ADMIN_TWO_PERSON=1 on the server (#1639), give a test- ADMIN_TOKENS key: only it deletes the test accounts (made in the last 24 hours) without a second approval.
//
// ADMIN_TOKEN may be ADMIN_TOKEN itself or a scoped token (ADMIN_TOKENS) with the "invites" scope (監査 T-14).
// Behind Cloudflare Access (ADMIN_ACCESS_AUD), also give the Access service token: CF_ACCESS_CLIENT_ID and
// CF_ACCESS_CLIENT_SECRET (Access then adds the Cf-Access-Jwt-Assertion the server checks).
// The run also checks that /api/admin/invites refuses a call without a token (401, or 403 behind Access).
//
// The labels it looks for are the English ones, so both contexts run in en-US (a Japanese PC otherwise gets the Japanese screens).
// Creates one invite (on open sign-up with Turnstile too: an operator's invite stands
// for the check, so the run never needs to solve it), registers a throwaway account (@example.test), adds one
// item, signs in again at both widths (list → open the item → Security), on the
// phone also keeps an offline copy, reads it with the network off and deletes it, fails
// on any console error (CSP and SRI violations show up there), and then deletes
// the throwaway account from the Security screen so nothing is left behind.
// #3358: at the end it times sign-in, unlock and open (prod-login-timing.mjs --budget, under the conditions of
// docs/speed-budget.json) and fails when a median is over the limit there. CAP_PRODCHECK_SKIP_TIMING=1 leaves it out.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
// #3369: this run's own refusals are not counted into the operator's alert (selftest.mjs)
await import("./selftest.mjs");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
const promoToken = process.env.PROMO_TOKEN ?? "";   // #1577: an ADMIN_TOKENS key with the "pro" scope turns on the promo-code check
  // #1577 promo codes (only with PROMO_TOKEN, an ADMIN_TOKENS key with the "pro" scope): make two 1-day codes,
  // revoke one and see the plan page refuse it, use the other and see Premium, then revoke it too (nothing left open).
async function promoCheck(pg) {
    const pa = (method, path, body) =>
      fetch(base + path, { method, headers: { authorization: `Bearer ${promoToken}`, "content-type": "application/json", ...accessHeaders }, body: body && JSON.stringify(body) });
    const made = await pa("POST", "/api/admin/promo-codes", { days: 1, max_uses: 1, ttl_days: 1, count: 2 });
    const mb = await made.json().catch(() => ({}));
    ok(made.status === 201 && mb.codes?.length === 2, `promo: two 1-day codes made (${made.status})`);
    const [use, dead] = mb.codes ?? [];
    const seen = problems.length;
    try {
      ok((await pa("DELETE", `/api/admin/promo-codes/${dead.id}`)).status === 200, "promo: one code revoked");
      const box = pg.getByTestId("plan-promo");
      await box.getByTestId("promo-code").fill(dead.code);
      await box.getByTestId("promo-redeem").click();
      ok(await box.getByText("This code is not valid or has expired.").waitFor({ timeout: 30_000 }).then(() => true, () => false), "promo: the revoked code is refused");
      await box.getByTestId("promo-code").fill(use.code);
      await box.getByTestId("promo-redeem").click();
      ok(await pg.getByText(/Code accepted\. Premium until/).waitFor({ timeout: 30_000 }).then(() => true, () => false), "promo: the open code turns the account Premium");
      if (shots) await pg.screenshot({ path: join(shots, "phone-plan-promo.png"), fullPage: true });
    } finally {
      await pa("DELETE", `/api/admin/promo-codes/${use.id}`);
      const list = await (await pa("GET", "/api/admin/promo-codes")).json().catch(() => ({ codes: [] }));
      const mine = list.codes.filter((c) => c.id === use.id || c.id === dead.id);
      ok(mine.length === 2 && mine.every((c) => c.status === "revoked"), `promo: both test codes are revoked (${mine.map((c) => `${c.status}/${c.used_count}`).join(", ")})`);
      // each code entry logs 4 "%c… font-size:0" lines (not from app.js), and the refused code is the 400 we asked for: not faults
      problems.push(...problems.splice(seen).filter((p) => !/status of 400|^\w+: %c%[do] font-size:0/.test(p)));
    }
  }
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const accessHeaders = process.env.CF_ACCESS_CLIENT_ID
  ? { "cf-access-client-id": process.env.CF_ACCESS_CLIENT_ID, "cf-access-client-secret": process.env.CF_ACCESS_CLIENT_SECRET ?? "" }
  : {};
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const health = await fetch(base + "/api/health");
const hBody = await health.json();
ok(health.status === 200 && hBody.ok === true, `/api/health 200 (version ${hBody.version}, signup ${hBody.signup})`);
for (const path of ["/legal/", "/terms/", "/privacy/"]) {
  const r = await fetch(base + path, { redirect: "manual" });
  const t = r.status === 200 ? await r.text() : "";
  ok(r.status === 200 && /<h1/.test(t) && t.includes("/legal-assets/style.css"), `${path} is served on this domain (${r.status})`);
}
const idx = await fetch(base + "/");
const csp = idx.headers.get("content-security-policy") ?? "";
const html = await idx.text();
ok(idx.status === 200 && csp.includes("script-src 'self'") && !csp.includes("unsafe-inline"), "index.html served with strict CSP");
ok(/<script[^>]+integrity="sha384-/.test(html) && /<link[^>]+integrity="sha384-/.test(html), "script and stylesheet carry SRI");

{
  // no token: never through (401; 403 when Access stands in front and answers first)
  const r = await fetch(base + "/api/admin/invites", { method: "GET", redirect: "manual" });
  ok([401, 403, 302].includes(r.status), `/api/admin/invites without a token is refused (${r.status})`);
}

let invite;
let inviteId = null;
if (hBody.signup === "invite" || (hBody.signup === "open" && hBody.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", {
    method: "POST",
    headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", ...accessHeaders },
    body: JSON.stringify({ ttl_seconds: 3600, note: "prod-check (deleted with its account)" }),
  });
  ok(r.status === 201, `invite created (${r.status})`);
  const made = await r.json();
  invite = made.code;
  inviteId = made.id;
}

const email = `prodcheck-${Date.now()}@example.test`;
let master = `prod check ${Math.random().toString(36).slice(2)} ${Date.now()}`;
const item = { title: "Example Bank", username: "alice.example", url: "https://bank.example.org/login" };
const problems = [];
// #5629: Turnstile's own refusals of the test browser (see watch)
const TURNSTILE_HOST = "challenges.cloudflare.com";
const turnstileNoise = [];
const turnstile403 = {};
const watch = (page, tag) => {
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`${tag}: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`${tag}: ${String(e)}`));
  page.on("dialog", (d) => d.accept());
  // #5629: "Failed to load resource: net::ERR_BLOCKED_BY_RESPONSE…" names no URL; record which request it was
  // (in any frame, the Turnstile check's included) so the next failure says where it came from
  // The cause seen (2026-12-31, 1 run in 4): Cloudflare's Turnstile answers this headless browser with a 403 for its
  // challenge frame, and that error page carries no CORP, so the vault's COEP (require-corp) blocks it. That is
  // Cloudflare judging the test browser, not the vault: such lines are kept apart (printed, not failed) as long as
  // the failing requests were Turnstile's own. Any other blocked request, or a 403 with no Turnstile 403 behind it, fails.
  page.on("requestfailed", (r) => {
    const t = r.failure()?.errorText ?? "";
    if (!/ERR_BLOCKED_BY_RESPONSE/.test(t)) return;
    const line = `${tag}: blocked ${r.resourceType()} ${r.url().slice(0, 160)}`;
    if (new URL(r.url()).host === TURNSTILE_HOST) turnstileNoise.push(line);
    else problems.push(line);
  });
  page.on("response", (r) => {
    if (r.status() === 403 && new URL(r.url()).host === TURNSTILE_HOST) turnstile403[tag] = (turnstile403[tag] ?? 0) + 1;
  });
  // name the request behind a "status of 500" console line
  page.on("response", async (r) => {
    if (r.status() >= 500) problems.push(`${tag}: ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname} ${(await r.text().catch(() => "")).slice(0, 200)}`);
  });
  // 監査 T-10: keep the last full sync (since=0) so the vault manifest can be checked.
  // #3353: the first page of each vault may come inside the sign-in's answer (first.sync) instead.
  page.on("response", async (r) => {
    const u = new URL(r.url());
    if (r.status() !== 200 || !u.pathname.startsWith("/api/")) return;
    const full = u.pathname === "/api/sync" && u.searchParams.get("since") === "0";
    if (!full && r.request().method() !== "POST") return;
    try {
      const body = await r.json();
      if (full) lastSync = body;
      else for (const page of Object.values(body?.first?.sync ?? {})) if (!page.has_more) lastSync = page;
    } catch {}
  });
};
let lastSync = null;
const manifestOk = (s) =>
  !!s && !!s.manifest && s.manifest.seq === s.cursor && s.manifest.key_gen === 0 && typeof s.manifest.mac === "string";
const signIn = async (page) => {
  await page.goto(base + "/");
  // A reload can come back still signed in; sign out first so this is a fresh sign-in (the T-59 key hook needs one).
  const form = page.getByLabel("Email");
  const menu = page.getByTestId("account-menu");
  await form.or(menu).first().waitFor({ timeout: 30_000 });
  if (!(await form.isVisible())) {
    await menu.click();
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
  }
  await form.fill(email);
  await page.getByLabel("Master password").fill(master);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByTestId("items").getByText(item.title).waitFor({ timeout: 90_000 });
};
// The account menu holds "Account"; everything else is in the side menu (folded on phones).
const go = async (p, name) => {
  const [grp, sub] = name.split("/");
  if (["Sharing", "Your data", "Account", "Support"].includes(grp)) {
    await p.getByTestId("account-menu").click();
    return p.locator("details.um .dd").getByRole("link", { name: sub, exact: true }).click();
  }
  if ((p.viewportSize()?.width ?? 1280) <= 900) await p.locator("#navtg").click();
  const side = p.locator("aside.side");
  if (!sub) return side.getByRole("link", { name: grp, exact: true }).click();
  const fold = side.locator("details.fold").filter({ has: p.locator("summary .lb", { hasText: new RegExp(`^${grp}$`) }) });
  if (!(await fold.evaluate((d) => d.open))) await fold.locator("summary").click();
  await fold.getByRole("link", { name: sub, exact: true }).click();
};
const noSideScroll = (page) => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);

const browser = await chromium.launch();
let registered = false;
try {
  // ---------- PC ----------
  const pc = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" })).newPage();
  watch(pc, "pc");
  await pc.goto(base + "/");
  await pc.getByRole("button", { name: "Create an account" }).waitFor();
  if (shots) await pc.screenshot({ path: join(shots, "pc-signin.png") });
  ok(await pc.getByTestId("legal-bar").getByRole("link", { name: "Commercial transactions notice" }).isVisible(), "pc: the sign-in page links the commercial transactions notice");
  if (invite) {
    // the invite comes in the link (#invite=…), as an operator hands it out; it opens the sign-up form
    await pc.goto("about:blank");
    await pc.goto(`${base}/#invite=${invite}`);
    await pc.getByRole("button", { name: "Create account" }).waitFor();
    ok((await pc.getByTestId("turnstile").count()) === 0, "pc: with an invite the form asks for no security check");
  } else await pc.getByRole("button", { name: "Create an account" }).click();
  await pc.getByLabel("Email").fill(email);
  // ASVS V6.2.4・V6.2.11 (#1467): a common or context-word master password is refused before anything is sent
  const weakChecks = async (p, tag) => {
    const posted = [];
    const onReq = (r) => r.method() === "POST" && new URL(r.url()).pathname.startsWith("/api/") && posted.push(r.url());
    p.on("request", onReq);
    // on an invite-only server the form opened without the link (the phone) has a required, empty Invite code:
    // the browser stops the submit there, before the password check runs (#1903). Nothing is sent either way.
    const inv = p.getByLabel("Invite code");
    if ((await inv.count()) && !(await inv.inputValue())) await inv.fill(invite ?? "prodcheck-weak");
    for (const [weak, says, name] of [
      ["capsecurity2026", "easy-to-guess words", "context"],
      ["password123456", "most common passwords", "common"],
    ]) {
      await p.getByLabel("Master password", { exact: true }).fill(weak);
      await p.getByLabel("Repeat master password").fill(weak);
      await p.getByRole("button", { name: "Create account" }).click();
      await p.getByRole("alert").filter({ hasText: says }).waitFor({ timeout: 10_000 });
      ok(posted.length === 0, `${tag}: sign-up refuses "${weak}" (${says}) and sends nothing`);
      if (shots) await p.screenshot({ path: join(shots, `${tag}-signup-weak-${name}.png`), fullPage: true });
    }
    p.off("request", onReq);
  };
  await weakChecks(pc, "pc");
  await pc.getByLabel("Master password", { exact: true }).fill(master);
  await pc.getByLabel("Repeat master password").fill(master);
  if (invite) await pc.getByLabel("Invite code").fill(invite);
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await pc.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await pc.getByRole("button", { name: "Create account" }).click();
  await pc.getByTestId("recovery-code").waitFor({ timeout: 90_000 });
  registered = true;
  await pc.getByTestId("recovery-download").click();
  await pc.getByRole("button", { name: "Continue" }).click();
  // #4442: the questions right after sign-up (all optional) are skipped
  await pc.getByTestId("onboarding-skip").click({ timeout: 30_000 });
  await pc.getByRole("button", { name: "New item" }).click();
  await pc.getByLabel("Title").fill(item.title);
  await pc.getByLabel("Username").fill(item.username);
  await pc.getByRole("button", { name: "Generate", exact: true }).click();
  const generated = await pc.locator('input[name="item-password"]').inputValue();
  await pc.getByLabel("Website").fill(item.url);
  await pc.getByRole("button", { name: "Save" }).click();
  await pc.getByTestId("items").getByText(item.title).waitFor({ timeout: 30_000 });
  await pc.getByTestId("account-menu").click();
  await pc.getByRole("button", { name: "Sign out", exact: true }).click();
  lastSync = null;
  await signIn(pc);
  ok(true, "pc: sign in → the list shows the item");
  ok(manifestOk(lastSync), `pc: /api/sync carries the vault manifest (seq = cursor, key_gen 0) ${JSON.stringify(lastSync && { cursor: lastSync.cursor, seq: lastSync.manifest?.seq, key_gen: lastSync.manifest?.key_gen })}`);
  if (shots) await pc.screenshot({ path: join(shots, "pc-list.png") });
  await pc.getByTestId("items").getByText(item.title).click();
  ok((await pc.locator('input[name="item-password"]').inputValue()) === generated, "pc: the item opens and decrypts");
  if (shots) await pc.screenshot({ path: join(shots, "pc-item.png") });
  await pc.getByRole("button", { name: "Cancel" }).click();
  // A new account is on the free plan: the band leads to the Premium page, then to the plan page.
  const band = pc.getByTestId("premium-band");
  ok(await band.isVisible(), "pc: the free plan shows the Premium band");
  ok((await pc.locator("aside.side").getByRole("link", { name: /alias/i }).count()) === 0, "pc: the side menu has no paid features");
  await band.getByTestId("band-aliases").click();
  await pc.getByTestId("premium").waitFor({ timeout: 30_000 });
  ok(true, "pc: the band opens the Premium page");
  if (shots) await pc.screenshot({ path: join(shots, "pc-premium.png"), fullPage: true });
  await pc.getByTestId("premium-plan").click();
  await pc.getByTestId("plan").waitFor({ timeout: 30_000 });
  ok(await pc.getByTestId("plan-trial").isVisible(), "pc: the plan page offers the free switch to Premium");
  // #1908: the WordPress box is on the plan page as before; a new account watches no site, so no "Site watch"
  ok(await pc.getByTestId("plan-wp").waitFor({ timeout: 15_000 }).then(() => true, () => false), "pc: the plan page shows the WordPress box");
  ok((await pc.getByTestId("wp-sites").count()) === 0, "pc: no Site watch without a watched site");
  if (shots) await pc.screenshot({ path: join(shots, "pc-plan.png"), fullPage: true });
  await go(pc, "Account/Delete account");
  await pc.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  ok(true, "pc: the account screen opens");
  if (shots) await pc.screenshot({ path: join(shots, "pc-security.png"), fullPage: true });
  ok(await noSideScroll(pc), "pc: no horizontal scroll");

  // ---------- 監査 T-09: an item outside the trash cannot be deleted for good ----------
  let bearer = null;
  let saved = null;
  pc.on("request", (r) => {
    const a = r.headers()["authorization"];
    if (a && new URL(r.url()).pathname.startsWith("/api/")) bearer = a;
  });
  pc.on("response", async (r) => {
    const u = new URL(r.url());
    if (r.request().method() === "PUT" && /^\/api\/items\/[^/]+$/.test(u.pathname) && r.status() === 200) {
      try {
        saved = { id: decodeURIComponent(u.pathname.split("/").pop()), revision: (await r.json()).revision };
      } catch {}
    }
  });
  // 監査 T-59: the session is bound to a key made in the page at sign-in (not extractable). Keep a handle on
  // it so the T-09 request below can be signed in the page the way the app signs.
  await pc.addInitScript(() => {
    const gen = crypto.subtle.generateKey.bind(crypto.subtle);
    crypto.subtle.generateKey = async (...a) => {
      const k = await gen(...a);
      if (a[0] && a[0].name === "ECDSA") window.__capSessionKey = k;
      return k;
    };
  });
  await pc.goto(base + "/");
  await signIn(pc);
  await pc.getByRole("button", { name: "New item" }).click();
  await pc.getByLabel("Title").fill("T-09 probe");
  await pc.getByRole("button", { name: "Save" }).click();
  await pc.getByTestId("items").getByText("T-09 probe").waitFor({ timeout: 30_000 });
  ok(!!bearer && !!saved, "pc: the probe item was saved");
  const direct = await fetch(`${base}/api/items/${encodeURIComponent(saved.id)}`, {
    method: "DELETE",
    headers: { authorization: bearer, "if-match": String(saved.revision) },
  });
  const dj = await direct.json().catch(() => ({}));
  ok(direct.status === 401, `T-59: the copied token without the device's signature is refused (${direct.status} ${dj.error})`);
  const seen = problems.length;
  const signed = await pc.evaluate(
    async ({ url, auth, rev }) => {
      const k = window.__capSessionKey;
      if (!k) return { status: 0, error: "no session key" };
      const u = new URL(url);
      const t = Date.now();
      const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const hash = b64(await crypto.subtle.digest("SHA-256", new Uint8Array(0)));
      const msg = new TextEncoder().encode(`cap-proof-v1\nDELETE\n${u.pathname + u.search}\n${t}\n${hash}`);
      const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, msg);
      const r = await fetch(url, { method: "DELETE", headers: { authorization: auth, "if-match": rev, "x-cap-proof": `${t}.${b64(sig)}` } });
      return { status: r.status, error: (await r.json().catch(() => ({}))).error };
    },
    { url: `${base}/api/items/${encodeURIComponent(saved.id)}`, auth: bearer, rev: String(saved.revision) },
  );
  // The browser logs the expected 409 of this probe as a console error; it is not a page fault.
  problems.push(...problems.splice(seen).filter((p) => !/status of 409/.test(p)));
  ok(signed.status === 409 && signed.error === "trash first",`T-09: DELETE outside the trash is refused (${signed.status} ${signed.error})`);
  await pc.getByTestId("items").getByText("T-09 probe").click();
  await pc.getByRole("button", { name: "Delete" }).click();
  await pc.getByTestId("trash-open").click();
  await pc.getByTestId("trash").getByText("T-09 probe").waitFor({ timeout: 30_000 });
  await pc.getByTestId("trash-delete").click();
  await pc.getByText("The trash is empty.").waitFor({ timeout: 30_000 });
  ok(true, "T-09: in the trash, delete for good works");
  await pc.getByRole("button", { name: "Back" }).click();

  // ---------- phone ----------
  const phoneCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, locale: "en-US" });
  const phone = await phoneCtx.newPage();
  watch(phone, "phone");
  await phone.goto(base + "/");
  await phone.getByRole("button", { name: "Create an account" }).click();
  await phone.getByLabel("Email").fill(`prodcheck-weak-${Date.now()}@example.test`);
  await weakChecks(phone, "phone");
  ok(await noSideScroll(phone), "phone: the sign-up form with the warning has no horizontal scroll");
  lastSync = null;
  await signIn(phone);
  ok(true, "phone: sign in → the list shows the item");
  ok(manifestOk(lastSync), "phone: reopening reads the same vault manifest (seq = cursor, key_gen 0)");
  ok(await noSideScroll(phone), "phone: list has no horizontal scroll");
  // the plan is read after the list is shown, so the band can arrive a moment later
  ok(await phone.getByTestId("premium-band").waitFor({ timeout: 15_000 }).then(() => true, () => false), "phone: the free plan shows the Premium band");
  if (shots) await phone.screenshot({ path: join(shots, "phone-list.png") });
  await phone.getByTestId("items").getByText(item.title).click();
  ok((await phone.locator('input[name="item-password"]').inputValue()) === generated, "phone: the item opens and decrypts");
  ok(await noSideScroll(phone), "phone: item has no horizontal scroll");
  if (shots) await phone.screenshot({ path: join(shots, "phone-item.png") });
  await phone.getByRole("button", { name: "Cancel" }).click();
  await go(phone, "Account/Delete account");
  await phone.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  ok(await noSideScroll(phone), "phone: Security has no horizontal scroll");
  if (shots) await phone.screenshot({ path: join(shots, "phone-security.png"), fullPage: true });

  // ---------- phone: installable, and the offline copy reads with no network ----------
  const pwa = await phone.evaluate(async () => {
    const link = document.querySelector('link[rel="manifest"]')?.getAttribute("href");
    const m = link ? await (await fetch(link)).json() : null;
    const reg = await navigator.serviceWorker.ready;
    return { name: m?.name, display: m?.display, scope: reg.scope, active: !!reg.active };
  });
  ok(pwa.display === "standalone" && pwa.active && pwa.scope === base + "/", `phone: manifest is standalone and the service worker is active (${pwa.name})`);
  await go(phone, "Your data/Offline copy");
  await phone.getByTestId("offline-state").waitFor({ timeout: 30_000 });
  await phone.getByTestId("offline-state").filter({ hasText: /\w/ }).waitFor();
  ok((await phone.getByTestId("offline-state").textContent()) === "Off.", "phone: the offline copy page shows it off by default");
  await phone.getByRole("button", { name: "Keep an offline copy on this device" }).click();
  await phone.getByTestId("offline-state").filter({ hasText: /^On\./ }).waitFor({ timeout: 30_000 });
  await phone.getByTestId("offline-state").scrollIntoViewIfNeeded();
  if (shots) await phone.screenshot({ path: join(shots, "phone-offline-on.png") });
  await phoneCtx.setOffline(true);
  await phone.reload();
  await phone.getByTestId("offline").waitFor({ timeout: 20_000 });
  ok(true, "phone: with no network the page opens from the service worker");
  await phone.getByLabel("Master password").fill(master);
  await phone.getByRole("button", { name: "Open offline copy" }).click();
  await phone.getByRole("button", { name: new RegExp(item.title) }).waitFor({ timeout: 90_000 });
  if (shots) await phone.screenshot({ path: join(shots, "phone-offline-list.png") });
  await phone.getByRole("button", { name: new RegExp(item.title) }).click();
  ok((await phone.locator('input[name="item-password"]').inputValue()) === generated, "phone: offline, the master password opens the copy and the item reads");
  if (shots) await phone.screenshot({ path: join(shots, "phone-offline-item.png") });
  await phone.getByRole("button", { name: "Lock" }).click();
  await phone.getByRole("button", { name: "Delete the offline copy" }).click();
  await phone.getByRole("button", { name: "Open the offline copy" }).waitFor({ state: "hidden" });
  ok(true, "phone: the offline copy was deleted from the device");
  await phoneCtx.setOffline(false);
  await signIn(phone);

  // ---------- the free switch to Premium: the band goes at once ----------
  // With PROMO_TOKEN the account turns Premium by a promo code (#1577) instead of the free switch.
  await phone.getByTestId("band-aliases").click();
  await phone.getByTestId("premium").waitFor({ timeout: 30_000 });
  await phone.getByTestId(promoToken ? "premium-plan" : "premium-trial").click();
  await phone.getByTestId("plan").waitFor({ timeout: 30_000 });
  if (promoToken) await promoCheck(phone);
  ok(await phone.getByTestId("premium-band").waitFor({ state: "detached", timeout: 15_000 }).then(() => true, () => false), "phone: after the free switch the Premium band is gone");
  if (shots) await phone.screenshot({ path: join(shots, "phone-after-switch.png") });
  // #1942: the WordPress box at phone width, inside the screen (no sideways overflow)
  const wpBox = phone.getByTestId("plan-wp");
  ok(await wpBox.waitFor({ timeout: 15_000 }).then(() => true, () => false), "phone: the plan page shows the WordPress box");
  const wpOver = await wpBox.evaluate((el) => el.getBoundingClientRect().right - document.documentElement.clientWidth);
  ok(wpOver <= 1, `phone: the WordPress box fits the screen (${Math.round(wpOver)} px over)`);
  if (shots) { await wpBox.scrollIntoViewIfNeeded(); await phone.screenshot({ path: join(shots, "phone-plan-wp.png") }); }
  await go(phone, "Account/Delete account");
  await phone.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  ok((await phone.getByTestId("premium-band").count()) === 0, "phone: the band stays gone on other screens");

  // ---------- ASVS V5.4.1 (#1466): an attachment download is an attachment named by its id only ----------
  // Premium is on now (attachments are a paid feature). Signed in the pc page with its session key, as the app signs.
  const att = await pc.evaluate(
    async ({ base, auth }) => {
      const k = window.__capSessionKey;
      if (!k) return { error: "no session key" };
      const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const call = async (method, path, body, extra = {}) => {
        const t = Date.now();
        const hash = b64(await crypto.subtle.digest("SHA-256", body ?? new Uint8Array(0)));
        const msg = new TextEncoder().encode(`cap-proof-v1\n${method}\n${path}\n${t}\n${hash}`);
        const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, msg);
        return fetch(base + path, { method, body, headers: { authorization: auth, "x-cap-proof": `${t}.${b64(sig)}`, ...extra } });
      };
      const rid = () => b64(crypto.getRandomValues(new Uint8Array(18)));
      const me = await (await call("GET", "/api/account")).json();
      const id = rid();
      const q = `?vault=${encodeURIComponent(me.account_id)}`;
      const put = await call("PUT", `/api/attachments/${id}${q}&item=${rid()}`, crypto.getRandomValues(new Uint8Array(64)), { "content-type": "application/octet-stream" });
      if (put.status !== 201) return { error: `upload ${put.status} ${(await put.json().catch(() => ({}))).error ?? ""}` };
      const got = await call("GET", `/api/attachments/${id}${q}`);
      await got.arrayBuffer();
      const del = await call("DELETE", `/api/attachments/${id}${q}`);
      return { id, status: got.status, cd: got.headers.get("content-disposition"), ct: got.headers.get("content-type"), del: del.status };
    },
    { base, auth: bearer },
  );
  ok(
    att.status === 200 && att.cd === `attachment; filename="${att.id}.bin"` && att.ct === "application/octet-stream" && att.del === 200,
    `V5.4.1: the attachment download says ${JSON.stringify(att.cd ?? att.error)} (deleted ${att.del ?? "-"})`,
  );

  // ---------- #1469: change the master password on the phone; the pc's session ends ----------
  {
    const oldMaster = master;
    const newMaster = `prod check new ${Math.random().toString(36).slice(2)} ${Date.now()}`;
    // through the menu, not a page load: a vault reopened from the session kept on the device (#5169) was not opened
    // with the master password, and the page then says to lock and unlock first
    await go(phone, "Security/Master password");
    const sec = phone.getByTestId("master-password-section");
    await sec.waitFor({ timeout: 60_000 });
    const fill = async (cur, pw) => {
      await sec.getByLabel("Current master password").fill(cur);
      await sec.getByLabel("New master password", { exact: true }).fill(pw);
      await sec.getByLabel("Repeat new master password").fill(pw);
      await sec.getByRole("button", { name: "Change master password" }).click();
    };
    await fill(oldMaster, "password123456");
    await sec.getByRole("alert").filter({ hasText: "most common passwords" }).waitFor({ timeout: 10_000 });
    ok(await noSideScroll(phone), "phone: the master password page has no horizontal scroll");
    if (shots) await phone.screenshot({ path: join(shots, "phone-change-master.png"), fullPage: true });
    await fill(oldMaster, newMaster);
    await sec.getByTestId("master-password-changed").waitFor({ timeout: 90_000 });
    master = newMaster;
    ok(true, "phone: the master password was changed");
    const pcStatus = await pc.evaluate(
      async ({ base, auth }) => {
        const k = window.__capSessionKey;
        if (!k) return "no session key";
        const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        const path = "/api/sync?since=0";
        const t = Date.now();
        const hash = b64(await crypto.subtle.digest("SHA-256", new Uint8Array(0)));
        const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, new TextEncoder().encode(`cap-proof-v1\nGET\n${path}\n${t}\n${hash}`));
        return (await fetch(base + path, { headers: { authorization: auth, "x-cap-proof": `${t}.${b64(sig)}` } })).status;
      },
      { base, auth: bearer },
    );
    ok(pcStatus === 401, `the pc's session ended with the change (${pcStatus})`);
    // a fresh browser: the old password is refused, the new one opens the vault (pc width)
    const fresh = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" })).newPage();
    await fresh.goto(base + "/");
    await fresh.getByLabel("Email").fill(email);
    await fresh.getByLabel("Master password").fill(oldMaster);
    await fresh.getByRole("button", { name: "Sign in", exact: true }).click();
    ok(await fresh.getByText(/Wrong (email or )?master password/).first().waitFor({ timeout: 90_000 }).then(() => true, () => false), "the old master password no longer opens the vault");
    if (shots) await fresh.screenshot({ path: join(shots, "pc-old-master-refused.png") });
    await fresh.getByLabel("Master password").fill(newMaster);
    await fresh.getByRole("button", { name: "Sign in", exact: true }).click();
    ok(await fresh.getByTestId("items").getByText(item.title).waitFor({ timeout: 90_000 }).then(() => true, () => false), "the new master password opens the vault");
    await fresh.goto(base + "/security/master-password");
    await fresh.getByTestId("master-password-section").waitFor({ timeout: 60_000 });
    if (shots) await fresh.screenshot({ path: join(shots, "pc-change-master.png"), fullPage: true });
    await fresh.context().close();
    await go(phone, "Account/Delete account");
    await phone.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  }

  // ASVS V14.3.1 (#1494): signing out clears the item draft and the logout answers Clear-Site-Data: "cache"
  {
    await phone.evaluate(() => sessionStorage.setItem("cap.itemDraft", JSON.stringify({ title: "draft from prod-check" })));
    const logout = phone.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/logout", { timeout: 30_000 });
    await phone.getByTestId("account-menu").click();
    await phone.getByRole("button", { name: "Sign out", exact: true }).click();
    const lr = await logout;
    const csd = (await lr.allHeaders())["clear-site-data"] ?? "";
    ok(lr.status() === 200 && csd.includes('"cache"'), `POST /api/logout answers clear-site-data: "cache" (${lr.status()} ${csd || "none"})`);
    await phone.getByLabel("Email").waitFor({ timeout: 30_000 });
    ok((await phone.evaluate(() => sessionStorage.getItem("cap.itemDraft"))) === null, "sign out removed the item draft from sessionStorage");
    await signIn(phone);
    await go(phone, "Account/Delete account");
    await phone.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  }

  // ---------- leave nothing behind ----------
  const box = phone.getByTestId("delete-account");
  await box.scrollIntoViewIfNeeded();
  await box.getByLabel("Master password").fill(master);
  await box.getByLabel(`Type ${email} to confirm`).fill(email);
  await box.getByRole("button", { name: "Delete my account" }).click();
  await box.getByTestId("delete-yes").click(); // #3910: the last question on the page
  await phone.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 90_000 });
  registered = false;
  ok(true, "the throwaway account deleted itself");

  // #5629: a bare "status of 403" console line is Turnstile's when Turnstile answered that page 403 as often
  const left403 = { ...turnstile403 };
  const bad = problems.filter((p) => {
    if (/status of 401|ERR_INTERNET_DISCONNECTED/.test(p)) return false;
    const m = /^([^:]+): Failed to load resource: (?:net::ERR_BLOCKED_BY_RESPONSE\S*|the server responded with a status of 403 \(\))$/.exec(p);
    if (m && turnstileNoise.some((n) => n.startsWith(`${m[1]}: `)) && (!/403/.test(p) || (left403[m[1]] ?? 0) > 0)) {
      if (/403/.test(p)) left403[m[1]]--;
      turnstileNoise.push(p);
      return false;
    }
    return true;
  });
  if (turnstileNoise.length) console.log(`  note: Turnstile refused the test browser (not counted, #5629): ${turnstileNoise.join(" | ")}`);
  ok(bad.length === 0, `no console errors (CSP, SRI or other)${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  // keep what each open page showed when a step timed out
  if (shots) {
    let n = 0;
    for (const ctx of browser.contexts()) for (const p of ctx.pages()) await p.screenshot({ path: join(shots, `fail-${n++}.png`), fullPage: true }).catch(() => {});
  }
  console.log(`problems so far: ${problems.join(" | ") || "none"}`);
  throw e;
} finally {
  await browser.close();
  // #4680: a failed step used to leave the account ("delete it by hand"); the admin removes it now, found by the run's invite
  if (registered || inviteId) {
    const H = { authorization: `Bearer ${admin}`, ...accessHeaders };
    const list = inviteId ? await fetch(base + "/api/admin/invites", { headers: H }).then((x) => x.json()).catch(() => ({ invites: [] })) : { invites: [] };
    const mine = (list.invites ?? []).find((i) => i.id === inviteId);
    if (mine?.status === "unused") {
      const d = await fetch(`${base}/api/admin/invites/${encodeURIComponent(mine.id)}`, { method: "DELETE", headers: H });
      console.log(`cleanup: the run's unused invite revoked (${d.status}); no account was made`);
    } else if (mine?.used_by) {
      const d = await fetch(`${base}/api/admin/accounts/${encodeURIComponent(mine.used_by)}`, { method: "DELETE", headers: H });
      console.log(d.status === 200 || d.status === 404 ? `cleanup: ${email} ${d.status === 200 ? "deleted by the admin (200)" : "already gone (404)"}` : `LEFT BEHIND  ${email} (admin DELETE ${d.status}; delete it by hand)`);
    } else if (registered) console.log(`LEFT BEHIND?  ${email} (the run's invite was not found; check by hand)`);
  }
}
// ---------- #3358: the speed limits (docs/speed-budget.json), by the median of a few runs ----------
if (process.env.CAP_PRODCHECK_SKIP_TIMING === "1") console.log("timing: left out (CAP_PRODCHECK_SKIP_TIMING=1)");
else {
  const b = JSON.parse(readFileSync(process.env.CAP_SPEED_BUDGET ?? new URL("../../../docs/speed-budget.json", import.meta.url), "utf8"));
  const c = b.conditions ?? {};
  // #3407: the limits are for a line in Japan (speed-budget.json). From elsewhere (the cloud's scheduled run is in the
  // US) the paths are still walked and their times printed, but not held against the limits. CAP_SPEED_LOC overrides
  const loc = process.env.CAP_SPEED_LOC ?? (await fetch(base + "/cdn-cgi/trace").then((x) => x.text()).then((t) => /^loc=(\w+)/m.exec(t)?.[1]).catch(() => undefined));
  const judged = !loc || loc === "JP";
  const r = spawnSync(
    process.execPath,
    [join(dirname(fileURLToPath(import.meta.url)), "prod-login-timing.mjs"), "--vaults", String(c.vaults ?? 3), "--items", String(c.items ?? 300), "--runs", String(c.runs ?? 3), "--path", "signin,unlock,open", ...(judged ? ["--budget"] : [])],
    { env: process.env, encoding: "utf8", timeout: 15 * 60_000 },
  );
  const lines = `${r.stdout ?? ""}${r.stderr ?? ""}`.split("\n");
  for (const l of lines) if (/^BUDGET |over docs\/speed-budget|LEFT BEHIND|throwaway account deleted/.test(l)) console.log(`  ${l}`);
  if (!judged) {
    for (const l of lines) if (/^\| (signin|unlock|open) /.test(l)) console.log(`  ${l}`);
    ok(r.status === 0, `sign-in, unlock and open work (times not judged: this line is in ${loc}, the budget is for JP)${r.status === 0 ? "" : `: ${lines.filter((l) => l.trim()).slice(-3).join(" / ").slice(0, 400)}`}`);
  } else ok(r.status === 0, `sign-in, unlock and open are within docs/speed-budget.json (${b.phase}, median of ${c.runs ?? 3}, ${c.vaults ?? 3} vaults, ${c.items ?? 300} items)${r.status === 0 ? "" : `: ${lines.filter((l) => l.trim()).slice(-3).join(" / ").slice(0, 400)}`}`);
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
