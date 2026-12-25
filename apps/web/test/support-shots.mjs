// Screenshots of the support desk (v0.41): open a request, the operator answers through
// the admin API, the answer shows in the app, a follow-up reopens it, close.
//   node apps/web/test/support-shots.mjs DIR [ja]
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { killTrees } from "../../server/test/procs.mjs";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const shots = process.argv[2];
const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

const mails = [];
const relay = createServer((req, res) => {
  let raw = "";
  req.on("data", (d) => (raw += d));
  req.on("end", () => {
    mails.push({ path: req.url, body: JSON.parse(raw) });
    res.end("{}");
  });
});
await new Promise((r) => relay.listen(0, "127.0.0.1", r));
const relayBase = `http://127.0.0.1:${relay.address().port}`;

const persist = mkdtempSync(join(tmpdir(), "cap-gate-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const base = `http://localhost:${port}`;
const child = spawn(process.execPath, [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
  ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:relay.example.com",
  "--var", "ALIAS_SENDER:relay@mail.example.test", "--var", `RELAY_API_BASE:${relayBase}`, "--var", `PUBLIC_ORIGIN:${base}`, 
  "--var", "ADMIN_TOKEN:shots-admin-token-0123456789abcdefghij",
  "--show-interactive-dev-session=false"], { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try { if ((await fetch(`${base}/api/health`)).ok) break; } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(log);
  await new Promise((r) => setTimeout(r, 500));
}

const lang = process.argv[3] === "ja" ? "ja" : "en";
const browser = await chromium.launch();
let failed = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failed++; };
const admin = (method, path, body) => fetch(base + path, { method, headers: { authorization: "Bearer shots-admin-token-0123456789abcdefghij", "content-type": "application/json" }, body: body && JSON.stringify(body) });
try {
  for (const [w, h, tag] of [[1280, 860, "pc"], [390, 844, "phone"]]) {
    const page = await (await browser.newContext({ viewport: { width: w, height: h }, locale: lang === "ja" ? "ja-JP" : "en-US" })).newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const master = "correct horse battery staple 42";
    const email = `shots-${tag}-${Date.now()}@example.test`;
    await page.goto(base + "/");
    await page.getByRole("button", { name: lang === "ja" ? "アカウントを作る" : "Create an account" }).click();
    await page.locator("#email, input[type=email]").first().fill(email);
    const pws = page.locator("input[type=password]");
    await pws.nth(0).fill(master);
    await pws.nth(1).fill(master);
    await page.locator("form button[type=submit]").first().click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.locator("input[type=checkbox]").first().check();
    await page.locator("button.primary, button[type=submit]").last().click();
    await page.getByTestId("support-open").click();
    await page.getByTestId("support-warning").waitFor();
    await page.getByTestId("support-subject").fill("Cannot sign in on my phone");
    await page.getByTestId("support-body").fill("The app says my password is wrong on the phone." + "\n" + "It works on the PC.");
    await page.screenshot({ path: join(shots, `${tag}-${lang}-support-new.png`), fullPage: true });
    await page.getByTestId("support-send").click();
    await page.getByTestId("support-sent").waitFor();
    ok(true, `${tag}: request sent`);
    const list = await (await admin("GET", "/api/admin/support")).json();
    const t = list.tickets.find((x) => x.email === email);
    ok(!!t, `${tag}: the operator sees it`);
    ok((await admin("POST", `/api/admin/support/${t.id}`, { body: "Please check that Caps Lock is off on the phone keyboard." })).ok, `${tag}: operator answered`);
    await page.getByRole("button", { name: lang === "ja" ? "戻る" : "Back" }).click();
    await page.getByTestId("support-ticket").first().waitFor();
    await page.screenshot({ path: join(shots, `${tag}-${lang}-support-list.png`), fullPage: true });
    await page.getByTestId("support-ticket").first().click();
    await page.locator(".support-msg.staff").waitFor();
    ok((await page.getByTestId("support-status").textContent()).length > 0, `${tag}: status shown`);
    await page.getByTestId("support-reply").fill("That was it. Thank you!");
    await page.getByTestId("support-reply-send").click();
    await page.locator(".support-msg.user").nth(1).waitFor();
    await page.screenshot({ path: join(shots, `${tag}-${lang}-support-thread.png`), fullPage: true });
    await page.getByTestId("support-close").click();
    await page.getByTestId("support-close").waitFor({ state: "hidden" });
    ok((await (await admin("GET", `/api/admin/support/${t.id}`)).json()).ticket.status === "closed", `${tag}: closed`);
    ok(errors.length === 0, `${tag}: no page errors ${errors.join(" ")}`);
  }
} finally {
  await browser.close();
  killTrees([child]); // not `taskkill /T`: it can take the user's terminal with it
  relay.close();
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
console.log(failed ? `${failed} failed` : "support shots: all passed");
process.exit(failed ? 1 : 0);
