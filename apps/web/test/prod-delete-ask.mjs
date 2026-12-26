// #3958: the last question before an account is deleted (#3910) against a deployed server, in Japanese.
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<a test- key> node apps/web/test/prod-delete-ask.mjs [--shots DIR]
//
// A throwaway account (@example.test) opens the delete box, presses "Delete my account" and gets the question.
// The page is switched to Japanese in place; at PC width (1280) and phone width (390) the question, the
// official edition's note about what is kept, and both buttons must be visible with no sideways overflow.
// "Cancel" puts the form back, then the account really deletes itself with "Yes, delete everything".
import "./selftest.mjs";
import { join } from "node:path";
import { chromium, ok, finish, register, cleanup } from "./prod-lib.mjs";

const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";
const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prod-delete-ask", problems, acct);
  const p = acct.page;
  await p.getByTestId("account-menu").click();
  await p.locator("details.um .dd").getByRole("link", { name: "Delete account", exact: true }).click();
  const box = p.getByTestId("delete-account");
  await box.waitFor({ timeout: 30_000 });
  await box.scrollIntoViewIfNeeded();
  const fill = async () => {
    await box.locator('input[type="password"]').first().fill(acct.master);
    await box.locator('input:not([type="password"])').first().fill(acct.email);
  };
  await box.getByLabel("Master password").fill(acct.master);
  await box.getByLabel(`Type ${acct.email} to confirm`).fill(acct.email);
  await box.getByRole("button", { name: "Delete my account" }).click();
  const ask = box.getByTestId("delete-ask");
  await ask.waitFor({ timeout: 15_000 });
  await p.locator('select[name="lang"]').selectOption("ja");

  for (const [width, height] of [[1280, 860], [390, 844]]) {
    await p.setViewportSize({ width, height });
    await ask.scrollIntoViewIfNeeded();
    const title = (await ask.locator("#delete-ask-title").innerText()).trim();
    ok(title === "本当にすべてのデータを消しますか？", `${width} the question is in Japanese: ${title}`);
    const kept = ask.getByTestId("delete-kept");
    const note = (await kept.count()) ? (await kept.innerText()).trim() : "";
    ok(/7\s*年/.test(note), `${width} the note about what is kept for 7 years shows: ${note.slice(0, 80)}`);
    ok((await ask.getByTestId("delete-yes").isVisible()) && (await ask.getByTestId("delete-cancel").isVisible()), `${width} both buttons show`);
    const over = await p.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    ok(over <= 0, `${width} no sideways overflow (${over}px)`);
    const edge = await ask.evaluate((el) => Math.max(...[el, ...el.querySelectorAll("*")].map((e) => e.getBoundingClientRect().right)) - innerWidth);
    ok(edge <= 0, `${width} nothing in the question runs past the right edge (${Math.round(edge)}px)`);
    if (shots) {
      await ask.screenshot({ path: join(shots, `delete-ask-ja-${width}.png`) });
      await p.screenshot({ path: join(shots, `delete-ask-ja-${width}-page.png`) });
    }
  }

  await ask.getByTestId("delete-cancel").click();
  ok(await ask.isHidden(), "Cancel hides the question and nothing was sent");
  await p.setViewportSize({ width: 1280, height: 860 });
  await p.locator('select[name="lang"]').selectOption("en");
  await fill();
  await box.getByRole("button", { name: "Delete my account" }).click();
  await box.getByTestId("delete-yes").click();
  await p.getByText("Your account and everything in it were deleted.").waitFor({ timeout: 90_000 });
  acct.registered = false;
  ok(true, "the throwaway account deleted itself after the question");
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).slice(0, 600)}`);
} finally {
  await cleanup(acct).catch((e) => console.log(`cleanup: ${e}`));
  await browser.close();
}
for (const p of problems) ok(false, p);
finish();
