// Screenshots of the relay-mode alias settings (v0.27): unconfirmed → link → confirmed.
//   node apps/web/test/relay-shots.mjs DIR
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

const persist = mkdtempSync(join(tmpdir(), "cap-relay-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const base = `http://localhost:${port}`;
const child = spawn(process.execPath, [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
  ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:relay.example.com",
  "--var", "ALIAS_SENDER:relay@mail.example.test", "--var", `RELAY_API_BASE:${relayBase}`, "--var", `PUBLIC_ORIGIN:${base}`,
  "--show-interactive-dev-session=false"], { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] });
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
for (const deadline = Date.now() + 90_000; ; ) {
  try { if ((await fetch(`${base}/api/health`)).ok) break; } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(log);
  await new Promise((r) => setTimeout(r, 500));
}

const browser = await chromium.launch();
let failed = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failed++; };
try {
  for (const [w, h, tag] of [[1280, 860, "pc"], [390, 844, "phone"]]) {
    const page = await (await browser.newContext({ viewport: { width: w, height: h } })).newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    const master = "correct horse battery staple 42";
    await page.goto(base + "/");
    await page.getByRole("button", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(`shots-${tag}-${Date.now()}@example.test`);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    // audit T-12: a new vault gets a device key by default; this flow uses the password alone
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("button", { name: "Aliases" }).click();
    const dest = `me-${tag}@example.org`;
    await page.getByLabel("Forward to").fill(dest);
    await page.getByRole("button", { name: "Save", exact: true }).click();
    const state = page.getByTestId("alias-dest-state");
    await state.getByText("We sent a confirmation link").waitFor({ timeout: 30_000 });
    ok(await page.getByRole("button", { name: "Send the link again" }).isVisible(), `${tag}: link sent, resend button shown`);
    await page.screenshot({ path: join(shots, `${tag}-relay-pending.png`), fullPage: true });
    const link = /(http\S+verify-destination\?t=\S+)/.exec(mails.filter((m) => m.body.to === dest).at(-1).body.text)[1];
    const v = await page.context().newPage();
    await v.goto(link);
    await v.screenshot({ path: join(shots, `${tag}-relay-verify.png`) });
    await v.getByRole("button", { name: /Confirm/ }).click();
    await v.getByText("Confirmed").first().waitFor();
    await v.screenshot({ path: join(shots, `${tag}-relay-confirmed-page.png`) });
    await page.getByRole("button", { name: "Back" }).click();
    await page.getByRole("button", { name: "Aliases" }).click();
    await page.getByTestId("alias-dest-state").getByText("Confirmed.").waitFor({ timeout: 30_000 });
    ok(!(await page.getByRole("button", { name: "Send the link again" }).isVisible()), `${tag}: confirmed, resend hidden`);
    await page.screenshot({ path: join(shots, `${tag}-relay-confirmed.png`), fullPage: true });
    ok(errors.length === 0, `${tag}: no page errors ${errors.join(" ")}`);
  }
} finally {
  await browser.close();
  killTrees([child]); // not `taskkill /T`: it can take the user's terminal with it
  relay.close();
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
console.log(failed ? `${failed} failed` : "relay shots: all passed");
process.exit(failed ? 1 : 0);
