// The content script's card / address fill in a real page (Playwright + Chromium):
// <select> options matched by value or label, input/change events fired,
// hidden and other-form fields left alone, the origin re-checked.
//
//   node scripts/build.mjs && node test/forms-browser.mjs
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const content = readFileSync(join(here, "..", "dist", "chrome", "content.js"), "utf8");

let failures = 0;
const ok = (c, m) => {
  console.log(`${c ? "PASS" : "FAIL"}  ${m}`);
  if (!c) failures++;
};

const PAGE = `<!doctype html><meta charset=utf-8><body>
<form id=pay>
  <input name=holder autocomplete=cc-name>
  <input name=num autocomplete="cc-number" inputmode=numeric>
  <select name=mm autocomplete=cc-exp-month><option value="">MM</option>${Array.from({ length: 12 }, (_, i) => `<option value="${i + 1}">${String(i + 1).padStart(2, "0")}</option>`).join("")}</select>
  <select name=yy autocomplete=cc-exp-year><option value="">YY</option><option>2028</option><option>2029</option><option>2030</option></select>
  <input name=cvc type=password autocomplete=off>
  <input name=trap autocomplete=cc-csc style="opacity:0">
</form>
<form id=ship>
  <input autocomplete="shipping family-name"><input autocomplete="shipping given-name">
  <input autocomplete="shipping postal-code"><select autocomplete="shipping address-level1"><option>Osaka</option><option value="13">Tokyo</option></select>
  <input autocomplete="shipping address-level2"><input autocomplete="shipping address-line1"><input autocomplete="shipping address-line2">
  <input type=tel autocomplete="shipping tel">
</form>
<form id=login><input type=email autocomplete=username><input type=password autocomplete=current-password></form>
<script>window.events=0;document.addEventListener("change",()=>window.events++,true)</script>`;

const server = createServer((_q, r) => (r.writeHead(200, { "content-type": "text/html" }), r.end(PAGE)));
await new Promise((res) => server.listen(0, "127.0.0.1", res));
const port = server.address().port;
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${port}/`);
  await page.addScriptTag({ content });
  const origin = `http://127.0.0.1:${port}`;
  const probe = await page.evaluate(() => window.__capSecurity.probe());
  ok(probe.cards === 1 && probe.addresses === 1, `probe sees one card form and one address form (${JSON.stringify(probe)})`);
  const r = await page.evaluate((o) => window.__capSecurity.fillForm("card", { holder: "Taro Yamada", number: "4242 4242 4242 4242", expiry: "07/29", cvc: "123" }, o), origin);
  ok(r.ok && r.filled === 5, `card: 5 fields filled (${JSON.stringify(r)})`);
  const v = await page.evaluate(() => Object.fromEntries([...document.querySelectorAll("#pay [name]")].map((e) => [e.name, e.value])));
  ok(v.holder === "Taro Yamada" && v.num === "4242424242424242" && v.mm === "7" && v.yy === "2029" && v.cvc === "123", `card values land in the right fields (${JSON.stringify(v)})`);
  ok(v.trap === "", "an invisible CVC field is left empty");
  ok((await page.evaluate(() => window.events)) >= 5, "change events fire for the page's scripts");
  const a = await page.evaluate(
    (o) =>
      window.__capSecurity.fillForm(
        "address",
        { full_name: "山田 太郎", address1: "1-2-3 Chiyoda", address2: "Room 401", city: "Chiyoda-ku", region: "Tokyo", postal_code: "100-0001", country: "", phone: "03-1234-5678", email: "" },
        o,
      ),
    origin,
  );
  const av = await page.evaluate(() => [...document.querySelectorAll("#ship input, #ship select")].map((e) => e.value));
  ok(a.ok && JSON.stringify(av) === JSON.stringify(["山田", "太郎", "100-0001", "13", "Chiyoda-ku", "1-2-3 Chiyoda", "Room 401", "03-1234-5678"]), `address: every field, prefecture by its label (${JSON.stringify(av)})`);
  const lv = await page.evaluate(() => [...document.querySelectorAll("#login input")].map((e) => e.value));
  ok(lv.every((x) => x === ""), "the login form is never touched");
  const wrong = await page.evaluate(() => window.__capSecurity.fillForm("card", { holder: "", number: "4242424242424242", expiry: "", cvc: "" }, "https://evil.example"));
  ok(!wrong.ok, "a different origin than the background chose is refused");

  // #2446: read() for the popup's "Read from page" — an Entra-like new-user form: the user
  // principal name in a text box, the generated password in a read-only text box labelled Password
  const page2 = await browser.newPage();
  await page2.setContent(`<!doctype html><meta charset=utf-8><body>
    <label for=upn>User principal name</label><input id=upn value="breakglass@contoso.example">
    <label>Display name <input id=dn value="Break Glass"></label>
    <input type=search aria-label="Search resources" value="users">
    <input aria-label="Password" readonly value="Gen-Erated-77!">
    <input type=password style="display:none" value="hidden-secret">`);
  await page2.addScriptTag({ content });
  const r1 = await page2.evaluate(() => window.__capSecurity.read());
  ok(r1.username === "breakglass@contoso.example" && r1.password === "Gen-Erated-77!" && r1.top, `read: the UPN and the read-only generated password (${JSON.stringify(r1)})`);
  await page2.setContent(`<!doctype html><meta charset=utf-8><body><form><input type=email autocomplete=username value="a@b.example"><input type=password autocomplete=current-password></form>`);
  await page2.addScriptTag({ content });
  const r2 = await page2.evaluate(() => window.__capSecurity.read());
  ok(r2.username === "a@b.example" && r2.password === "", `read: an empty password box gives no password (${JSON.stringify(r2)})`);
  await page2.close();
} finally {
  await browser.close();
  server.close();
}
console.log(failures ? `${failures} failure(s)` : "forms: all passed");
process.exit(failures ? 1 : 0);
