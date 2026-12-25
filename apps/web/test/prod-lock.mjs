// Production run-through: lock → unlock (#3368 / 点検 E-2 ①).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-lock.mjs
//
// A throwaway account with one item: the top bar's Lock shows "Vault locked" with the item gone from the
// page, a wrong master password is refused and keeps it locked, the right one opens the list again with the
// item (the time from Unlock to the list is printed, for the 上限の表 of #3379), the item still decrypts,
// a reload after the unlock stays usable, and the account deletes itself. No console errors.
import { base, chromium, cleanup, deleteSelf, finish, ok, register } from "./prod-lib.mjs";

const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prodlock", problems, acct);
  const p = acct.page;
  ok(true, "lock: the throwaway account is on the list with its item");

  await p.getByTestId("shell-lock").click();
  await p.getByTestId("locked").waitFor({ timeout: 30_000 });
  ok((await p.getByTestId("items").count()) === 0 && !(await p.getByText(acct.item).isVisible()), "lock: Lock shows \"Vault locked\" and the item is gone from the page");

  const seen = problems.length;
  await p.getByLabel("Master password").fill(acct.master + " wrong");
  await p.getByRole("button", { name: "Unlock", exact: true }).click();
  const refused = await p.getByRole("alert").filter({ hasText: /\w/ }).first().waitFor({ timeout: 60_000 }).then(() => true, () => false);
  ok(refused && (await p.getByTestId("locked").isVisible()), "lock: a wrong master password is refused and the vault stays locked");
  // the refused unlock is an expected 4xx in the console, not a fault
  problems.push(...problems.splice(seen).filter((x) => !/status of 40[013]/.test(x)));

  await p.getByLabel("Master password").fill(acct.master);
  const t0 = Date.now();
  await p.getByRole("button", { name: "Unlock", exact: true }).click();
  const back = await p.getByTestId("items").getByText(acct.item).waitFor({ timeout: 90_000 }).then(() => true, () => false);
  ok(back, `lock: the master password unlocks and the list shows the item again (${Date.now() - t0} ms from Unlock)`);
  await p.getByTestId("items").getByText(acct.item).click();
  ok((await p.locator('input[name="item-password"]').count()) === 1, "lock: after the unlock the item opens");
  await p.getByRole("button", { name: "Cancel" }).click();

  await p.goto(base + "/");
  const after = await p.getByTestId("items").getByText(acct.item).or(p.getByTestId("locked")).or(p.getByLabel("Email")).first().waitFor({ timeout: 60_000 }).then(() => true, () => false);
  ok(after, "lock: a reload after the unlock opens a known screen (list, locked or sign-in)");
  if (await p.getByTestId("locked").isVisible()) {
    await p.getByLabel("Master password").fill(acct.master);
    await p.getByRole("button", { name: "Unlock", exact: true }).click();
  } else if (await p.getByLabel("Email").isVisible()) {
    await p.getByLabel("Email").fill(acct.email);
    await p.getByLabel("Master password").fill(acct.master);
    await p.getByRole("button", { name: "Sign in", exact: true }).click();
  }
  await p.getByTestId("items").getByText(acct.item).waitFor({ timeout: 90_000 });

  await deleteSelf(acct);
  ok(true, "lock: the throwaway account deleted itself");
  const bad = problems.filter((x) => !/status of 401/.test(x));
  ok(bad.length === 0, `lock: no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `lock: ${String(e?.message ?? e).split("\n")[0]}`);
  console.log(`problems so far: ${problems.join(" | ") || "none"}`);
} finally {
  await cleanup(acct);
  await browser.close();
}
finish();
