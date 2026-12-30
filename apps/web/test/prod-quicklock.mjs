// Production run-through: the vault stays open on its device, and the 4-digit passcode (#5169 / #5215).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-quicklock.mjs
//
// A throwaway account with one item: a reload finds the vault open without a password; Security → Lock and
// passcode shows "Never" and takes a passcode; Lock then asks for four digits (also after a reload) and the
// right ones open the list again; five wrong ones leave the master password alone (also after a reload); the
// master password opens it and the settings say the passcode is off; the account deletes itself.
// The local run with every case (times, tabs, Japanese): quicklock.mjs.
import { base, chromium, cleanup, deleteSelf, finish, ok, register } from "./prod-lib.mjs";

const problems = [];
const browser = await chromium.launch();
const acct = {};
const seen = async (loc, ms = 30_000) => {
  await loc.first().waitFor({ state: "visible", timeout: ms }).catch(() => {});
  return (await loc.count()) > 0 && (await loc.first().isVisible());
};
try {
  await register(browser, "prodquick", problems, acct);
  const p = acct.page;
  const list = () => p.getByTestId("items").getByText(acct.item);
  const pin = () => p.getByTestId("passcode");
  const master = () => p.getByLabel("Master password", { exact: true });
  const typePin = async (digits) => {
    await pin().waitFor({ timeout: 30_000 });
    await pin().fill(digits);
  };
  const lockNow = async () => {
    await p.getByTestId("shell-lock").click();
    await p.getByTestId("locked").waitFor({ timeout: 30_000 });
  };

  // ---------- open over a reload ----------
  await p.reload();
  ok(await seen(list(), 90_000), "quick: a reload finds the vault open, the item is on the list");
  ok((await p.locator('input[type="password"]').count()) === 0, "quick: and no password was asked for");

  // ---------- #5431: the pages that need the master password ask for it where they are ----------
  await p.goto(base + "/security/device-key");
  const dkAgain = p.getByTestId("dk-password-again");
  ok(await seen(dkAgain, 60_000), "quick: after a reload the device key page has a master password field of its own");
  await dkAgain.getByLabel("Master password", { exact: true }).fill(acct.master);
  await dkAgain.getByRole("button", { name: "Continue", exact: true }).click();
  ok(
    (await seen(p.getByTestId("device-key-section").getByRole("button", { name: "Turn on the device key" }), 90_000)) && (await p.getByTestId("locked").count()) === 0,
    "quick: the master password shows the device key form on the same page, the vault was not locked",
  );
  await p.goto(base + "/security/master-password");
  const mpAgain = p.getByTestId("mp-password-again");
  ok(await seen(mpAgain, 60_000), "quick: after a page load the master password page has the field too");
  await mpAgain.getByLabel("Master password", { exact: true }).fill(acct.master);
  await mpAgain.getByRole("button", { name: "Continue", exact: true }).click();
  ok(
    (await seen(p.getByTestId("master-password-section").getByRole("button", { name: "Change master password" }), 90_000)) && (await p.getByTestId("locked").count()) === 0,
    "quick: the master password shows the change form on the same page",
  );

  // ---------- the settings ----------
  await p.goto(base + "/security/lock");
  await p.getByTestId("auto-lock").waitFor({ timeout: 60_000 });
  ok((await p.getByTestId("auto-lock").inputValue()) === "0", "quick: Security > Lock and passcode shows Never");
  ok(/^Off\./.test(await p.getByTestId("passcode-status").innerText()), "quick: no passcode is set yet");
  await p.getByTestId("passcode-new").fill("2580");
  await p.getByTestId("passcode-again").fill("2580");
  await p.getByTestId("passcode-save").click();
  ok(await seen(p.getByTestId("passcode-saved").filter({ hasText: "The passcode is set." }), 60_000), "quick: a passcode is set");

  // ---------- lock → four digits ----------
  await lockNow();
  ok((await seen(pin())) && (await master().count()) === 0, "quick: Lock asks for 4 digits, not for the master password");
  await p.reload();
  ok((await seen(pin(), 60_000)) && (await p.getByTestId("account-menu").count()) === 0, "quick: a reload of the locked vault is still locked and asks for 4 digits");
  const t0 = Date.now();
  await typePin("2580");
  ok(await seen(p.getByTestId("account-menu"), 60_000), `quick: the 4 digits open the vault (${Date.now() - t0} ms)`);
  await p.goto(base + "/");
  ok(await seen(list(), 60_000), "quick: the item is back on the list");

  // ---------- five wrong ones ----------
  await lockNow();
  const before = problems.length;
  for (const left of [4, 3, 2]) {
    await typePin("1111");
    ok(await seen(p.getByText(`Wrong passcode. ${left} tries left.`)), `quick: a wrong passcode, ${left} tries left`);
  }
  await typePin("1111");
  ok(await seen(p.getByText("Wrong passcode. 1 try left, then the master password is needed.")), "quick: the fourth wrong try says one is left");
  await typePin("1111");
  ok(await seen(master()), "quick: the fifth wrong try asks for the master password");
  ok((await pin().count()) === 0 && (await p.getByTestId("use-passcode").count()) === 0, "quick: and the passcode is no longer offered");
  await p.reload();
  await p.locator('input[type="password"]').first().waitFor({ timeout: 60_000 });
  ok((await pin().count()) === 0 && (await p.getByTestId("account-menu").count()) === 0, "quick: after a reload too: no passcode, not open");
  // the refused passcodes are expected 4xx in the console, not faults
  problems.push(...problems.splice(before).filter((x) => !/status of 4\d\d/.test(x)));

  // ---------- the master password, and what the settings say ----------
  const mail = p.locator('input[type="email"]');
  if ((await mail.count()) && (await mail.first().isVisible()) && !(await mail.first().inputValue())) await mail.first().fill(acct.email);
  await p.locator('input[type="password"]').first().fill(acct.master);
  await p.locator('input[type="password"]').first().press("Enter");
  ok(await seen(p.getByTestId("account-menu"), 90_000), "quick: the master password opens the vault");
  // #5435: the session is kept a moment after the list shows (once the account's status was read); a page load
  // before that asks to sign in again (quicklock.mjs fell there on a slow machine)
  await p.waitForFunction(() => localStorage.getItem("cap.quick") === "1", null, { timeout: 60_000 }).catch(() => {});
  await p.goto(base + "/security/lock");
  await p.getByTestId("auto-lock").waitFor({ timeout: 60_000 });
  ok(/^Off\./.test(await p.getByTestId("passcode-status").innerText()), "quick: the settings say the passcode is off");
  await p.goto(base + "/");
  await list().waitFor({ timeout: 60_000 });

  await deleteSelf(acct);
  ok(true, "quick: the throwaway account deleted itself");
  const bad = problems.filter((x) => !/status of 401/.test(x));
  ok(bad.length === 0, `quick: no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `quick: ${String(e?.message ?? e).split("\n")[0]}`);
  console.log(`problems so far: ${problems.join(" | ") || "none"}`);
} finally {
  await cleanup(acct);
  await browser.close();
}
finish();
