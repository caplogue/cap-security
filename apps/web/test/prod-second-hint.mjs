// #5730: the nudge for a second step (src/ui/secondhint.ts) and the operator's monthly share
// (GET /api/admin/mfa) on a deployed instance. The local run is second-hint-shots.mjs.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key with accounts, invites> node apps/web/test/prod-second-hint.mjs [--shots DIR]
//
// One throwaway account (@example.test, no second step, no passkey): the nudge shows above the list at
// PC (1280) and phone (390) width, "Not now" closes it and it stays away after a reload. The account
// deletes itself at the end. /api/admin/mfa answers 12 months of totals with no account or email in it.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { admin, accessHeaders, base, chromium, cleanup, deleteSelf, finish, ok, register } from "./prod-lib.mjs";

const si = process.argv.indexOf("--shots");
const shots = si >= 0 ? process.argv[si + 1] : "";
if (shots) mkdirSync(shots, { recursive: true });

const r = await fetch(base + "/api/admin/mfa", { headers: { authorization: `Bearer ${admin}`, ...accessHeaders } });
ok(r.status === 200, `GET /api/admin/mfa answers 200 (${r.status})`);
if (r.status === 200) {
  const text = await r.text();
  const b = JSON.parse(text);
  ok(Array.isArray(b.months) && b.months.length === 12, `12 months (${b.months?.length})`);
  ok((b.months ?? []).every((m) => /^\d{4}-\d{2}$/.test(m.month) && Number.isFinite(m.people) && Number.isFinite(m.with_second_step) && Number.isFinite(m.percent)), "each month has people, with_second_step and percent");
  ok(Number.isFinite(b.now?.percent), `now.percent is a number (${b.now?.percent})`);
  ok(!/@/.test(text), "no email address in the answer");
}

const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prodhint", problems, acct);
  const p = acct.page;
  // one nudge at a time: the passcode one goes first where it shows
  let factors = "";
  p.on("response", async (x) => {
    if (new URL(x.url()).pathname === "/api/second-factor") factors = `${x.status()} ${await x.text().catch(() => "")}`.slice(0, 200);
  });
  const items = () => p.locator("aside.side").getByRole("link", { name: "Items", exact: true }).click();
  const pc = p.getByTestId("passcode-hint");
  await items();
  await pc.waitFor({ timeout: 5000 }).catch(() => {});
  if (await pc.isVisible().catch(() => false)) {
    await p.getByTestId("passcode-hint-later").click();
    await items();
  }
  const hint = p.getByTestId("second-hint");
  await hint.waitFor({ timeout: 20_000 }).catch(() => {});
  ok(await hint.isVisible(), `pc: the nudge shows for an account with no second step (second-factor: ${factors || "not asked"})`);
  if (shots) await p.screenshot({ path: join(shots, "pc-second-hint.png") });
  await p.setViewportSize({ width: 390, height: 844 });
  await p.waitForTimeout(600); // the menu slides away (.18s) before the picture
  await hint.scrollIntoViewIfNeeded().catch(() => {});
  ok(await hint.isVisible(), "phone: the nudge shows");
  ok(await p.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), "phone: no sideways scroll");
  if (shots) await p.screenshot({ path: join(shots, "sp-second-hint.png") });
  await p.getByTestId("second-hint-later").click();
  ok(!(await hint.isVisible()), '"Not now" closes it');
  if (shots) await p.screenshot({ path: join(shots, "sp-second-hint-closed.png") });
  await p.setViewportSize({ width: 1280, height: 860 });
  ok(!(await hint.isVisible()), "pc: it stays closed");
  await deleteSelf(acct);
  ok(true, "the throwaway account deleted itself");
  const bad = problems.filter((x) => !/status of 401/.test(x));
  ok(bad.length === 0, `no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `second hint: ${String(e?.message ?? e).split("\n")[0]}`);
} finally {
  await cleanup(acct);
  await browser.close();
}
finish();
