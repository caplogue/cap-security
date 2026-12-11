// After a deploy: look at the real instance in a real browser, at PC and phone width.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=... node apps/web/test/prod-check.mjs --shots DIR
//
// The labels it looks for are the English ones, so both contexts run in en-US (a Japanese PC otherwise gets the Japanese screens).
// Creates one invite (on open sign-up with Turnstile too: an operator's invite stands
// for the check, so the run never needs to solve it), registers a throwaway account (@example.test), adds one
// item, signs in again at both widths (list → open the item → Security), on the
// phone also keeps an offline copy, reads it with the network off and deletes it, fails
// on any console error (CSP and SRI violations show up there), and then deletes
// the throwaway account from the Security screen so nothing is left behind.
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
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
const idx = await fetch(base + "/");
const csp = idx.headers.get("content-security-policy") ?? "";
const html = await idx.text();
ok(idx.status === 200 && csp.includes("script-src 'self'") && !csp.includes("unsafe-inline"), "index.html served with strict CSP");
ok(/<script[^>]+integrity="sha384-/.test(html) && /<link[^>]+integrity="sha384-/.test(html), "script and stylesheet carry SRI");

let invite;
if (hBody.signup === "invite" || (hBody.signup === "open" && hBody.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", {
    method: "POST",
    headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" },
    body: JSON.stringify({ ttl_seconds: 3600, note: "prod-check (deleted with its account)" }),
  });
  ok(r.status === 201, `invite created (${r.status})`);
  invite = (await r.json()).code;
}

const email = `prodcheck-${Date.now()}@example.test`;
const master = `prod check ${Math.random().toString(36).slice(2)} ${Date.now()}`;
const item = { title: "Example Bank", username: "alice.example", url: "https://bank.example.org/login" };
const problems = [];
const watch = (page, tag) => {
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`${tag}: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`${tag}: ${String(e)}`));
  page.on("dialog", (d) => d.accept());
  // 監査 T-10: keep the last full sync (since=0) so the vault manifest can be checked
  page.on("response", async (r) => {
    const u = new URL(r.url());
    if (u.pathname !== "/api/sync" || u.searchParams.get("since") !== "0" || r.status() !== 200) return;
    try {
      lastSync = await r.json();
    } catch {}
  });
};
let lastSync = null;
const manifestOk = (s) =>
  !!s && !!s.manifest && s.manifest.seq === s.cursor && s.manifest.key_gen === 0 && typeof s.manifest.mac === "string";
const signIn = async (page) => {
  await page.goto(base + "/");
  await page.getByLabel("Email").fill(email);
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
  if (invite) {
    // the invite comes in the link (#invite=…), as an operator hands it out; it opens the sign-up form
    await pc.goto("about:blank");
    await pc.goto(`${base}/#invite=${invite}`);
    await pc.getByRole("button", { name: "Create account" }).waitFor();
    ok((await pc.getByTestId("turnstile").count()) === 0, "pc: with an invite the form asks for no security check");
  } else await pc.getByRole("button", { name: "Create an account" }).click();
  await pc.getByLabel("Email").fill(email);
  await pc.getByLabel("Master password", { exact: true }).fill(master);
  await pc.getByLabel("Repeat master password").fill(master);
  if (invite) await pc.getByLabel("Invite code").fill(invite);
  await pc.getByRole("button", { name: "Create account" }).click();
  await pc.getByTestId("recovery-code").waitFor({ timeout: 90_000 });
  registered = true;
  await pc.getByTestId("recovery-download").click();
  await pc.getByRole("button", { name: "Continue" }).click();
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
  if (shots) await pc.screenshot({ path: join(shots, "pc-plan.png"), fullPage: true });
  await go(pc, "Account/Delete account");
  await pc.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  ok(true, "pc: the account screen opens");
  if (shots) await pc.screenshot({ path: join(shots, "pc-security.png"), fullPage: true });
  ok(await noSideScroll(pc), "pc: no horizontal scroll");

  // ---------- phone ----------
  const phoneCtx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, locale: "en-US" });
  const phone = await phoneCtx.newPage();
  watch(phone, "phone");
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
  await phone.getByTestId("band-aliases").click();
  await phone.getByTestId("premium").waitFor({ timeout: 30_000 });
  await phone.getByTestId("premium-trial").click();
  await phone.getByTestId("plan").waitFor({ timeout: 30_000 });
  ok(await phone.getByTestId("premium-band").waitFor({ state: "detached", timeout: 15_000 }).then(() => true, () => false), "phone: after the free switch the Premium band is gone");
  if (shots) await phone.screenshot({ path: join(shots, "phone-after-switch.png") });
  await go(phone, "Account/Delete account");
  await phone.getByTestId("delete-account").waitFor({ timeout: 30_000 });
  ok((await phone.getByTestId("premium-band").count()) === 0, "phone: the band stays gone on other screens");

  // ---------- leave nothing behind ----------
  const box = phone.getByTestId("delete-account");
  await box.scrollIntoViewIfNeeded();
  await box.getByLabel("Master password").fill(master);
  await box.getByLabel(`Type ${email} to confirm`).fill(email);
  await box.getByRole("button", { name: "Delete my account" }).click();
  await phone.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 90_000 });
  registered = false;
  ok(true, "the throwaway account deleted itself");

  const bad = problems.filter((p) => !/status of 401|ERR_INTERNET_DISCONNECTED/.test(p));
  ok(bad.length === 0, `no console errors (CSP, SRI or other)${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} finally {
  await browser.close();
  if (registered) console.log(`LEFT BEHIND  ${email} (delete it by hand)`);
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
