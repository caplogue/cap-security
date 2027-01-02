// Production run-through: the page shows its build, and a tab left open learns of a new one (#3366 / #3403).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-version.mjs [--shots DIR] [--wait-deploy MINUTES [--ready FILE]]
//
// A throwaway account, at PC (1280) and phone (390) width: /security/devices shows "Version xxxxxxx · Browser"
// and the 7 letters are the head of app.js in /build.json. Then, with something half typed:
//   --wait-deploy N : the tab stays open until the server's /build.json lists another app.js (a real deploy,
//                     waited for up to N minutes), then the tab is looked at again
//   (without it)    : the answer to /build.json is swapped in the browser for one that lists another app.js
// → the band shows, what was typed is still there and the page was not reloaded; "Update" reloads it (and after
// a real deploy the page then shows the new build). The account deletes itself. No console errors.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { base, chromium, cleanup, deleteSelf, finish, ok, register } from "./prod-lib.mjs";

const arg = (name) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : "";
};
const shots = arg("--shots");
// VERSION_WAIT_DEPLOY / VERSION_READY: the same from the environment (deploy.mjs starts this through prod-suite)
const waitMin = Number(arg("--wait-deploy") || process.env.VERSION_WAIT_DEPLOY) || 0;
// --ready FILE: written when the tab is open and settled, so the caller knows it may deploy now
const readyFile = arg("--ready") || process.env.VERSION_READY || "";
if (shots) mkdirSync(shots, { recursive: true });

const manifest = async () => (await fetch(base + "/build.json", { cache: "no-store", headers: { "user-agent": "Mozilla/5.0 prod-version" } })).json();

const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prodversion", problems, acct);
  const p = acct.page;
  const before = await manifest();
  const head = before["app.js"].slice(0, 7);

  // what /build.json answers in the browser: "real" | "new" (another app.js, only without --wait-deploy)
  let mode = "real";
  let asked = 0;
  await p.route("**/build.json", async (route) => {
    asked++;
    if (mode === "new") return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ...before, "app.js": "f".repeat(64) }) });
    return route.continue();
  });

  const openDevices = async () => {
    await p.evaluate(() => {
      history.pushState({}, "", "/security/devices");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await p.getByTestId("security-devices").getByTestId("version-line").waitFor({ timeout: 30_000 });
  };
  const shown = () => p.evaluate(() => document.querySelector('[data-testid="security-devices"] [data-testid="version-hash"]')?.textContent ?? "");

  for (const [label, width] of [["pc", 1280], ["phone", 390]]) {
    await p.setViewportSize({ width, height: 860 });
    await openDevices();
    await p.waitForFunction(() => /^[0-9a-f?]{1,7}$/.test(document.querySelector('[data-testid="security-devices"] [data-testid="version-hash"]')?.textContent ?? ""), null, { timeout: 30_000 }).catch(() => {});
    const got = await shown();
    const line = (await p.getByTestId("security-devices").getByTestId("version-line").innerText()).replace(/\s+/g, " ");
    ok(got === head, `${label}: /security/devices shows the build "${line}" = the head of app.js in /build.json (${head})`);
    ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: no sideways scroll`);
    if (shots) await p.screenshot({ path: join(shots, `prod-version-${label}.png`), fullPage: true });
  }
  await p.setViewportSize({ width: 1280, height: 860 });

  // something being typed, and a mark that a reload would wipe
  await p.evaluate(() => {
    history.pushState({}, "", "/");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  const search = p.locator('input[type="search"]').first();
  await search.waitFor({ timeout: 30_000 });
  await search.fill("half typed");
  await p.evaluate(() => (window.__noReload = true));
  const intact = async () => (await search.inputValue()) === "half typed" && (await p.evaluate(() => window.__noReload === true));
  const band = p.getByTestId("version-band");
  // looking at the tab again asks at most once a minute
  const lookAgain = async () => {
    const n = asked;
    for (let i = 0; i < 16 && asked === n; i++) {
      await p.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
      await p.waitForTimeout(5000);
    }
    return asked > n;
  };

  ok((await lookAgain()) && (await band.count()) === 0 && (await intact()), "the same build: /build.json was asked, no band, the screen as it was");

  let after = before;
  if (waitMin) {
    if (readyFile) writeFileSync(readyFile, `${head}\n`);
    console.log(`waiting up to ${waitMin} min for a deploy (app.js now ${head}) …`);
    const until = Date.now() + waitMin * 60_000;
    while (Date.now() < until && (after = await manifest())["app.js"] === before["app.js"]) await new Promise((r) => setTimeout(r, 15_000));
    ok(after["app.js"] !== before["app.js"], `a deploy came while the tab was open (app.js ${head} → ${after["app.js"].slice(0, 7)})`);
    ok((await band.count()) === 0 && (await intact()), "the deploy itself did not touch the open tab (no band until it is looked at, nothing reloaded)");
  } else {
    mode = "new";
  }
  await lookAgain();
  await band.waitFor({ timeout: 15_000 }).catch(() => {});
  const text = (await band.count()) ? (await band.innerText()).replace(/\s+/g, " ") : "";
  ok(text.includes("A new version is available."), `${waitMin ? "after the deploy" : "another app.js in /build.json (swapped in the browser)"}: back on the tab the band shows (${text || "none"})`);
  ok(await intact(), "what was typed is still there and the page was not reloaded");
  await p.waitForTimeout(20_000);
  ok(await intact(), "20 seconds later still not reloaded (nothing reloads until Update is pressed)");
  if (shots) await p.screenshot({ path: join(shots, "prod-version-band-pc.png") });
  await p.setViewportSize({ width: 390, height: 860 });
  ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "phone width: no sideways scroll with the band");
  if (shots) await p.screenshot({ path: join(shots, "prod-version-band-phone.png") });
  await p.setViewportSize({ width: 1280, height: 860 });

  mode = "real";
  // #5432: no band = nothing to press; say what the tab and the server have instead of a 30 s click timeout
  if (!(await band.count())) {
    const now = await p.evaluate(async () => String((await (await fetch("/build.json", { cache: "no-store" })).json())["app.js"] ?? "").slice(0, 7)).catch(() => "?");
    throw new Error(`no band to press Update on (this tab opened on app.js ${head}, /build.json now lists ${now}, /build.json asked ${asked} times by the tab)`);
  }
  await band.getByTestId("version-update").click();
  await p.waitForFunction(() => window.__noReload === undefined, null, { timeout: 30_000 }).catch(() => {});
  ok(await p.evaluate(() => window.__noReload === undefined), "Update reloads the page");

  // back in (the reload may show the list, the locked screen or sign-in)
  const known = p.getByTestId("items").or(p.getByTestId("locked")).or(p.getByLabel("Email")).first();
  await known.waitFor({ timeout: 60_000 });
  if (await p.getByTestId("locked").isVisible()) {
    await p.getByLabel("Master password").fill(acct.master);
    await p.getByRole("button", { name: "Unlock", exact: true }).click();
  } else if (!(await p.getByTestId("items").isVisible())) {
    await p.getByLabel("Email").fill(acct.email);
    await p.getByLabel("Master password").fill(acct.master);
    await p.getByRole("button", { name: "Sign in", exact: true }).click();
  }
  await p.getByTestId("items").getByText(acct.item).waitFor({ timeout: 90_000 });
  if (waitMin) {
    await openDevices();
    const want = after["app.js"].slice(0, 7);
    await p.waitForFunction((w) => document.querySelector('[data-testid="security-devices"] [data-testid="version-hash"]')?.textContent === w, want, { timeout: 30_000 }).catch(() => {});
    ok((await shown()) === want, `after Update the page shows the new build (${await shown()} = ${want})`);
    ok((await band.count()) === 0, "and no band on the new build");
    await p.evaluate(() => {
      history.pushState({}, "", "/");
      dispatchEvent(new PopStateEvent("popstate"));
    });
    await p.getByTestId("items").getByText(acct.item).waitFor({ timeout: 30_000 });
  }

  await deleteSelf(acct);
  ok(true, "the throwaway account deleted itself");
  const bad = problems.filter((x) => !/status of 401/.test(x));
  ok(bad.length === 0, `no console errors${bad.length ? `: ${bad.join(" | ")}` : ""}`);
} catch (e) {
  ok(false, `version: ${String(e?.message ?? e).split("\n")[0]}`);
  console.log(`problems so far: ${problems.join(" | ") || "none"}`);
} finally {
  await cleanup(acct);
  await browser.close();
}
finish();
