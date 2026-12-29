// Shared parts of the production run-throughs (prod-lock.mjs, prod-mcp.mjs; #3368 / 点検 E-2).
//
// Each run makes one throwaway account (@example.test) from an operator's invite, as prod-check does,
// and deletes it at the end: from the account's own Security screen, and when a step failed before that,
// with DELETE /api/admin/accounts/:id (a test- key deletes accounts made in the last 24 hours alone).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key with accounts, invites> node apps/web/test/prod-<x>.mjs
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
export const { chromium } = require("playwright");
// #3369: the runs' own refusals are not counted into the operator's alert (selftest.mjs)
await import("./selftest.mjs");

export const base = (process.env.BASE ?? "").replace(/\/$/, "");
export const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
export const accessHeaders = process.env.CF_ACCESS_CLIENT_ID
  ? { "cf-access-client-id": process.env.CF_ACCESS_CLIENT_ID, "cf-access-client-secret": process.env.CF_ACCESS_CLIENT_SECRET ?? "" }
  : {};

let failures = 0;
export const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
  return cond;
};
export const finish = () => {
  console.log(failures ? `${failures} FAILED` : "ALL PASSED");
  process.exit(failures ? 1 : 0);
};

/** console errors and 5xx of a page, as prod-check collects them */
export function watch(page, tag, problems) {
  page.on("console", (m) => m.type() === "error" && problems.push(`${tag}: ${m.text()}`));
  page.on("pageerror", (e) => problems.push(`${tag}: ${String(e)}`));
  page.on("dialog", (d) => d.accept());
  page.on("response", async (r) => {
    if (r.status() >= 500) problems.push(`${tag}: ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`);
  });
}

export async function makeInvite(note) {
  const h = await (await fetch(base + "/api/health")).json();
  if (!(h.signup === "invite" || (h.signup === "open" && h.turnstile === true))) return null;
  const r = await fetch(base + "/api/admin/invites", {
    method: "POST",
    headers: { authorization: `Bearer ${admin}`, "content-type": "application/json", ...accessHeaders },
    body: JSON.stringify({ ttl_seconds: 3600, note }),
  });
  if (r.status !== 201) throw new Error(`invite not created (${r.status})`);
  const b = await r.json();
  return { id: b.id, code: b.code };
}

/**
 * Registers a throwaway account in a new PC-width context and leaves it on the list with one item.
 * Returns { page, email, master, item, accountId() } ; accountId is read from GET /api/account as the app makes it.
 */
export async function register(browser, tag, problems, holder = {}) {
  const inv = await makeInvite(`${tag} (deleted with its account)`);
  const invite = inv?.code;
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "en-US" });
  const page = await ctx.newPage();
  watch(page, tag, problems);
  let accountId = null;
  page.on("response", async (r) => {
    if (accountId || new URL(r.url()).pathname !== "/api/account" || r.request().method() !== "GET" || r.status() !== 200) return;
    try {
      accountId = (await r.json()).account_id ?? null;
    } catch {}
  });
  const email = `${tag}-${Date.now()}@example.test`;
  // not the tag: a password with the email's own words in it is refused at sign-up (ASVS V6.2.11)
  const rnd = () => Math.random().toString(36).slice(2, 10);
  const master = `run ${rnd()} ${rnd()} ${rnd()} ${Date.now()}`;
  // known to cleanup() from here on: a step that times out below still leaves nothing behind
  const acct = Object.assign(holder, { page, email, master, inviteId: inv?.id ?? null, registered: true, accountId: () => accountId });
  if (invite) {
    await page.goto(`${base}/#invite=${invite}`);
    await page.getByRole("button", { name: "Create account" }).waitFor({ timeout: 30_000 });
  } else {
    await page.goto(base + "/");
    await page.getByRole("button", { name: "Create an account" }).click();
  }
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Master password", { exact: true }).fill(master);
  await page.getByLabel("Repeat master password").fill(master);
  if (invite) await page.getByLabel("Invite code").fill(invite);
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 90_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "Continue" }).click();
  // #4442: the questions right after sign-up (all optional) are skipped
  await page.getByTestId("onboarding-skip").click({ timeout: 30_000 });
  const item = `${tag} item`;
  await page.getByRole("button", { name: "New item" }).click();
  await page.getByLabel("Title").fill(item);
  await page.getByLabel("Username").fill("alice.example");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByTestId("items").getByText(item).waitFor({ timeout: 30_000 });
  acct.item = item;
  return acct;
}

/** The holder deletes the account from Account → Delete account. */
export async function deleteSelf(acct) {
  const p = acct.page;
  await p.getByTestId("account-menu").click();
  await p.locator("details.um .dd").getByRole("link", { name: "Delete account", exact: true }).click();
  const box = p.getByTestId("delete-account");
  await box.waitFor({ timeout: 30_000 });
  await box.scrollIntoViewIfNeeded();
  await box.getByLabel("Master password").fill(acct.master);
  await box.getByLabel(`Type ${acct.email} to confirm`).fill(acct.email);
  await box.getByRole("button", { name: "Delete my account" }).click();
  await box.getByTestId("delete-yes").click(); // #3910: the last question on the page
  await p.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 90_000 });
  acct.registered = false;
}

/** After a failed step: the admin removes what is left (the test- key needs no second approval).
 * The account is found by the run's invite (used_by), or by the id the app read; an unused invite is revoked. */
export async function cleanup(acct) {
  if (!acct?.registered) return;
  const H = { authorization: `Bearer ${admin}`, ...accessHeaders };
  if (process.env.PROD_SHOTS && acct.page) await acct.page.screenshot({ path: `${process.env.PROD_SHOTS}/fail-${acct.email.split("@")[0]}.png`, fullPage: true }).catch(() => {});
  if (acct.page) {
    const said = await acct.page.locator('[role="alert"], .error, .notice').allTextContents().catch(() => []);
    console.log(`at the failure the page said: ${said.map((t) => t.trim()).filter(Boolean).join(" | ").slice(0, 300) || "(nothing)"} [${acct.page.url().replace(base, "")}]`);
  }
  let id = acct.accountId();
  if (acct.inviteId) {
    const list = await (await fetch(base + "/api/admin/invites", { headers: H })).json().catch(() => ({ invites: [] }));
    const mine = (list.invites ?? []).find((i) => i.id === acct.inviteId);
    if (mine?.status === "unused") {
      const d = await fetch(`${base}/api/admin/invites/${encodeURIComponent(mine.id)}`, { method: "DELETE", headers: H });
      console.log(`cleanup: the run's unused invite revoked (${d.status}); no account was made`);
      acct.registered = false;
      return;
    }
    id = id ?? mine?.used_by ?? null;
  }
  if (!id) return console.log(`LEFT BEHIND?  ${acct.email} (no account id seen; check by hand)`);
  const r = await fetch(`${base}/api/admin/accounts/${encodeURIComponent(id)}`, { method: "DELETE", headers: H });
  if (r.status === 200 || r.status === 404) {
    acct.registered = false;
    console.log(`cleanup: ${acct.email} ${r.status === 200 ? "deleted by the admin (200)" : "already gone (404)"}`);
  } else console.log(`LEFT BEHIND  ${acct.email} (admin DELETE ${r.status}; delete it by hand)`);
}
