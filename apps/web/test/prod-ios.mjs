// Production run-through: what the iOS app's web view is served (#5470 / #5473, App Store guideline 3.1.1).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key> node apps/web/test/prod-ios.mjs
//
// A throwaway account is made in a desktop browser, then signed in from a context with the iOS app's user
// agent (an iPhone's, with CAPSecurityiOS/<version> added): the plan page has no "Have a code?" box, and its
// legal links and the legal bar stay on this host with ?app=ios. /terms/?app=ios, opened with a plain Safari
// user agent (the app opens it in Safari), is the app's copy: a link back to the vault in place of the public
// site's header, no footer menu, no link to the pricing or sign-up page. The account deletes itself.
import { createRequire } from "node:module";
import { base, chromium, cleanup, deleteSelf, finish, ok, register, watch } from "./prod-lib.mjs";

const { devices } = createRequire(import.meta.url)("playwright");
const problems = [];
const browser = await chromium.launch();
const acct = {};
try {
  await register(browser, "prodios", problems, acct);

  const iphone = devices["iPhone 13"];
  const ios = await browser.newContext({ ...iphone, locale: "en-US", userAgent: `${iphone.userAgent} CAPSecurityiOS/1.0.0` });
  const pi = await ios.newPage();
  watch(pi, "ios", problems);
  await pi.goto(base + "/");
  await pi.getByLabel("Email").fill(acct.email);
  await pi.getByLabel("Master password").fill(acct.master);
  await pi.getByRole("button", { name: "Sign in", exact: true }).click();
  await pi.getByTestId("account-menu").click({ timeout: 90_000 });
  await pi.locator("details.um .dd").getByRole("link", { name: "Plan", exact: true }).click();
  const plan = pi.getByTestId("plan");
  await plan.waitFor({ timeout: 60_000 });
  ok((await pi.getByTestId("plan-promo").count()) === 0 && !((await plan.textContent()) ?? "").includes("Have a code?"), "iOS app: no Have a code? on the plan page");
  const hrefs = await pi.getByTestId("plan-legal").locator("a").evaluateAll((l) => l.map((a) => a.getAttribute("href")));
  ok(["/terms/?app=ios", "/legal/?app=ios", "/privacy/?app=ios"].every((x) => hrefs.includes(x)), `iOS app: the plan page's legal links stay on this host with ?app=ios (${hrefs.join(" ")})`);
  const bar = await pi.getByTestId("legal-bar").locator("a").evaluateAll((l) => l.map((a) => a.getAttribute("href")));
  ok(bar.includes("/terms/?app=ios") && bar.includes("/privacy/?app=ios"), `iOS app: the legal bar asks for the app's copy (${bar.join(" ")})`);
  if (process.env.PROD_SHOTS) await pi.screenshot({ path: `${process.env.PROD_SHOTS}/ios-plan.png`, fullPage: true });
  await ios.close();

  // the app opens the legal pages in Safari: a plain Safari user agent, the copy asked for by ?app=ios
  for (const path of ["/terms/", "/legal/", "/privacy/"]) {
    const r = await fetch(`${base}${path}?app=ios`, { headers: { "user-agent": iphone.userAgent, accept: "text/html" } });
    const html = await r.text();
    ok(
      r.status === 200 && html.includes('data-testid="legal-back"') && !/<header class="pbh"/.test(html) && !/<footer class="pbf"/.test(html) && !/<a\b[^>]*\bhref="[^"]*\/(?:pricing|signup|checkout)\b/.test(html),
      `Safari: ${path}?app=ios is the app's copy (${r.status}; back to the vault, no site menu, no link to pricing or sign-up)`,
    );
  }
  // and without ?app=ios the same browser gets the public page with its header
  const pub = await (await fetch(`${base}/terms/`, { headers: { "user-agent": iphone.userAgent, accept: "text/html" } })).text();
  ok(/<header class="pbh"/.test(pub) && !pub.includes('data-testid="legal-back"'), "Safari: /terms/ without ?app=ios keeps the site's header");

  await deleteSelf(acct);
  ok(true, "the account deleted itself");
  ok(problems.length === 0, `no console errors or 5xx (${problems.slice(0, 3).join(" | ") || "none"})`);
} catch (e) {
  ok(false, `the run stopped: ${String(e).slice(0, 300)}`);
} finally {
  await cleanup(acct).catch((e) => console.log(`cleanup: ${String(e).slice(0, 200)}`));
  await browser.close();
}
finish();
