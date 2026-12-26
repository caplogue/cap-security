// After a deploy, next to prod-check.mjs: three behaviours of the real instance that need their own accounts.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=... node apps/web/test/prod-features.mjs --shots DIR
// With ADMIN_TWO_PERSON=1 on the server (#1639), give a test- ADMIN_TOKENS key: only it deletes the test accounts (made in the last 24 hours) without a second approval.
//
// 1. ASVS V3.7.5 (#1460): a normal Chromium shows no warning band; with Trusted Types removed the band
//    (data-testid=weak-browser) names it and the sign-in form still opens. PC 1280 and phone 390.
// 2. Two-step sign-in (#1443): an account with the authenticator app on signs in with its 6-digit code
//    (and a wrong code is refused).
// 3. ASVS V5.4.3 (#1465): in the item editor the note that shared files are not scanned shows for a shared
//    vault and not for the personal one. PC 1280 and phone 390.
// Accounts are throwaways (@example.test) made with operator invites; all are deleted at the end
// (the admin DELETE), also when a step fails.
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import "./selftest.mjs";
import { createHmac } from "node:crypto";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const { CapClient } = await import("@cap/core");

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

/** RFC 6238 code (SHA1, 6 digits, 30 s) for a base32 secret at time t (ms). */
function totpAt(secret, t) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const mac = createHmac("sha1", key).update(msg).digest();
  const o = mac[19] & 15;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}

const adminCall = (method, path, body) =>
  fetch(base + path, {
    method,
    headers: { authorization: `Bearer ${admin}`, ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
const newInvite = async () => {
  const r = await adminCall("POST", "/api/admin/invites", { ttl_seconds: 3600, note: "prod-features (deleted with its account)" });
  if (r.status !== 201) throw new Error(`invite ${r.status}`);
  return (await r.json()).code;
};
const made = []; // account ids to delete at the end

const browser = await chromium.launch();
try {
  // ---------- 1. the warning band ----------
  for (const [tag, viewport] of [["pc", { width: 1280, height: 860 }], ["phone", { width: 390, height: 844 }]]) {
    for (const weak of [false, true]) {
      const ctx = await browser.newContext({ viewport, locale: "en-US", ...(tag === "phone" ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}) });
      if (weak) await ctx.addInitScript(() => { delete window.trustedTypes; });
      const p = await ctx.newPage();
      await p.goto(base + "/");
      await p.getByRole("button", { name: "Create an account" }).waitFor({ timeout: 30_000 });
      const band = await p.evaluate(() => document.querySelector("[data-testid=weak-browser]")?.getAttribute("data-weak") ?? null);
      const form = await p.locator("input[type=password]").first().isVisible();
      if (weak) ok(band !== null && /trusted/i.test(band) && form, `${tag}: without Trusted Types the band shows (${band}) and the sign-in form opens`);
      else ok(band === null && form, `${tag}: a normal browser shows no band and the sign-in form`);
      if (shots) await p.screenshot({ path: join(shots, `${tag}-band-${weak ? "weak" : "normal"}.png`) });
      await ctx.close();
    }
  }

  // ---------- 2. two-step sign-in with the authenticator app ----------
  {
    const email = `prodfeat-totp-${Date.now()}@example.test`;
    const master = `prod features totp ${Math.random().toString(36).slice(2)} ${Date.now()}`;
    const c = new CapClient(base);
    const reg = await c.register(email, master, undefined, await newInvite());
    made.push(reg.accountId);
    await c.login(email, master);
    const setup = await c.setupTotp(email, master);
    await c.enableTotp(totpAt(setup.secret, Date.now()));
    const wrong = new CapClient(base);
    const bad = await wrong
      .login(email, master, { secondFactor: (s) => s.finishCode("totp", totpAt(setup.secret, Date.now()) === "000000" ? "111111" : "000000") })
      .then(() => "signed in", (e) => String(e?.message ?? e));
    ok(bad !== "signed in", `a wrong 6-digit code is refused (${bad.slice(0, 60)})`);
    // the code used to turn the app on cannot be used again (no reuse of a step): wait for the next 30 s step
    await new Promise((r) => setTimeout(r, 30_000 - (Date.now() % 30_000) + 1500));
    const good = new CapClient(base);
    let kinds = [];
    await good.login(email, master, { secondFactor: (s) => ((kinds = s.kinds), s.finishCode("totp", totpAt(setup.secret, Date.now()))) });
    ok(kinds.includes("totp") && (await good.secondFactors()).totp === true, `the authenticator app's code signs in (asked for ${kinds.join(", ")})`);
  }

  // ---------- 3. the note on shared files ----------
  {
    const email = `prodfeat-share-${Date.now()}@example.test`;
    const master = `prod features share ${Math.random().toString(36).slice(2)} ${Date.now()}`;
    const c = new CapClient(base);
    const reg = await c.register(email, master, undefined, await newInvite());
    made.push(reg.accountId);
    for (const [tag, viewport] of [["pc", { width: 1280, height: 860 }], ["phone", { width: 390, height: 844 }]]) {
      const ctx = await browser.newContext({ viewport, locale: "en-US", ...(tag === "phone" ? { isMobile: true, hasTouch: true, deviceScaleFactor: 2 } : {}) });
      const p = await ctx.newPage();
      p.on("dialog", (d) => d.accept());
      await p.goto(base + "/");
      await p.getByLabel("Email").fill(email);
      await p.getByLabel("Master password").fill(master);
      await p.getByRole("button", { name: "Sign in", exact: true }).click();
      // an empty vault has no list yet: the account menu shows once the vault is open
      await p.getByTestId("account-menu").waitFor({ timeout: 90_000 });
      if (tag === "pc") {
        // shared vaults are a Premium feature: take the free switch, then make one
        await p.getByTestId("band-aliases").click();
        await p.getByTestId("premium").waitFor({ timeout: 30_000 });
        await p.getByTestId("premium-trial").click();
        await p.getByTestId("plan").waitFor({ timeout: 30_000 });
        await p.getByTestId("account-menu").click();
        await p.locator("details.um .dd").getByRole("link", { name: "Shared vaults", exact: true }).click();
        await p.getByRole("button", { name: "Create a shared vault" }).click();
        await p.locator('[data-testid^="vault-"]').first().waitFor({ timeout: 30_000 });
        await p.getByRole("button", { name: "Back" }).click();
      }
      await p.getByRole("button", { name: "New item" }).click();
      const note = p.getByTestId("attach-shared-note");
      await p.getByLabel("Vault").waitFor({ timeout: 30_000 });
      ok(await note.isHidden(), `${tag}: the personal vault shows no note on shared files`);
      if (shots) await p.screenshot({ path: join(shots, `${tag}-attach-personal.png`), fullPage: true });
      await p.getByLabel("Vault").selectOption({ index: 1 });
      await note.waitFor({ timeout: 10_000 }).catch(() => {});
      ok(await note.isVisible(), `${tag}: a shared vault shows it ("${((await note.textContent()) ?? "").trim().slice(0, 60)}…")`);
      if (shots) {
        await note.scrollIntoViewIfNeeded();
        await p.screenshot({ path: join(shots, `${tag}-attach-shared.png`), fullPage: true });
      }
      await ctx.close();
    }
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
