// How long a master-password sign-in takes on the real instance, and where the time goes (#2462).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<invites scope> node apps/web/test/prod-login-timing.mjs [--items N] [--runs N] [--cpu 4]
//
// Registers a throwaway account (@example.test, password only), adds N items through the page's own API
// client, then signs out and in again R times at PC width and prints, per run: click → list visible, and the
// requests in between (start/end ms after the click). The gap between the prelogin answer and the login
// request is the key derivation (Argon2id). --cpu slows the page's CPU (DevTools throttling) to stand in
// for a phone. Deletes the account at the end.
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? Number(process.argv[i + 1]) : d; };
const nItems = arg("--items", 1), runs = arg("--runs", 3), cpu = arg("--cpu", 1);

const h = await (await fetch(base + "/api/health")).json();
let invite;
if (h.signup === "invite" || (h.signup === "open" && h.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" }, body: JSON.stringify({ ttl_seconds: 3600, note: "#2462 login timing (deleted with its account)" }) });
  if (r.status !== 201) throw new Error(`invite ${r.status}`);
  invite = (await r.json()).code;
}
const email = `prodcheck-timing-${Date.now()}@example.test`;
const master = `timing ${Math.random().toString(36).slice(2)} ${Date.now()}`;
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
const pg = await ctx.newPage();
pg.on("dialog", (d) => d.accept());
if (cpu > 1) await (await ctx.newCDPSession(pg)).send("Emulation.setCPUThrottlingRate", { rate: cpu });
let registered = false;
try {
  await pg.goto(`${base}/${invite ? `#invite=${invite}` : ""}`);
  const reg = pg.getByRole("button", { name: "Create account" });
  if (!(await reg.isVisible().catch(() => false))) await pg.getByRole("link", { name: /create/i }).or(pg.getByRole("button", { name: /create an account/i })).first().click().catch(() => {});
  await pg.getByLabel("Email").fill(email);
  await pg.getByLabel("Master password", { exact: true }).fill(master);
  await pg.getByLabel("Repeat master password").fill(master);
  const inv = pg.getByLabel("Invite code");
  if (invite && (await inv.count()) && !(await inv.inputValue())) await inv.fill(invite);
  await pg.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await pg.getByRole("button", { name: "Create account" }).click();
  await pg.getByTestId("recovery-code").waitFor({ timeout: 90_000 });
  registered = true;
  await pg.getByTestId("recovery-download").click().catch(() => {});
  await pg.getByRole("button", { name: "Continue" }).click();
  for (let i = 0; i < Math.max(1, nItems); i++) {
    await pg.getByRole("button", { name: "New item" }).click();
    await pg.getByLabel("Title").fill(`Timing item ${String(i).padStart(4, "0")}`);
    await pg.getByLabel("Username").fill(`user${i}@example.org`);
    await pg.getByLabel("Website").fill(`https://site${i}.example.org/login`);
    await pg.getByRole("button", { name: "Save" }).click();
    await pg.getByTestId("items").getByText(`Timing item ${String(i).padStart(4, "0")}`).waitFor({ timeout: 30_000 });
  }
  for (let r = 0; r < runs; r++) {
    await pg.getByTestId("account-menu").click();
    await pg.getByRole("button", { name: "Sign out", exact: true }).click();
    await pg.getByLabel("Email").waitFor();
    await pg.getByLabel("Email").fill(email);
    await pg.getByLabel("Master password").fill(master);
    const reqs = [];
    const t0 = Date.now();
    const onReq = (q) => { if (q.url().startsWith(base + "/api/")) reqs.push({ q, s: Date.now() - t0 }); };
    const onFin = (q) => { const x = reqs.find((y) => y.q === q); if (x) x.e = Date.now() - t0; };
    pg.on("request", onReq); pg.on("requestfinished", onFin); pg.on("requestfailed", onFin);
    await pg.getByRole("button", { name: "Sign in", exact: true }).click();
    await pg.getByTestId("items").getByText("Timing item 0000").waitFor({ timeout: 120_000 });
    const total = Date.now() - t0;
    await pg.waitForTimeout(1500);
    pg.off("request", onReq); pg.off("requestfinished", onFin); pg.off("requestfailed", onFin);
    console.log(`run ${r + 1}: click → list ${total} ms (items ${nItems}, cpu x${cpu})`);
    for (const x of reqs) {
      const u = new URL(x.q.url());
      const size = await x.q.response().then((s) => s?.headers()["content-length"] ?? "?").catch(() => "?");
      console.log(`  ${String(x.s).padStart(6)} → ${String(x.e ?? "-").padStart(6)}  ${x.q.method()} ${u.pathname}${u.search ? "?…" : ""} ${size}B`);
    }
  }
  // leave nothing behind
  await pg.getByTestId("account-menu").click();
  await pg.locator("details.um .dd").getByRole("link", { name: "Delete account", exact: true }).click();
  const box = pg.getByTestId("delete-account");
  await box.waitFor({ timeout: 30_000 });
  await box.scrollIntoViewIfNeeded();
  await box.getByLabel("Master password").fill(master);
  await box.getByLabel(`Type ${email} to confirm`).fill(email);
  await box.getByRole("button", { name: "Delete my account" }).click();
  await pg.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 90_000 });
  registered = false;
  console.log("throwaway account deleted");
} finally {
  await browser.close();
  if (registered) console.log(`LEFT BEHIND  ${email} (delete it by hand)`);
}
