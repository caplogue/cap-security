// #2697 phone approval in a real browser (Playwright + Chromium) against the real Worker (wrangler dev,
// temporary D1).
//
//   npm run build -w @cap/web && node apps/web/test/phone-approval.mjs [--shots DIR]
//
// At PC (1280) and phone (390) width: a computer's request shows up as a card while the vault is open, with
// the same 6-digit code; approving opens the computer's vault without the master password leaving the page;
// a copy request names the item and the field; the card is translated and goes away on lock.
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const serverDir = join(here, "..", "..", "server");
const wrangler = join(serverDir, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const shotsIdx = process.argv.indexOf("--shots");
const shots = shotsIdx > 0 ? process.argv[shotsIdx + 1] : "";

let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const persist = mkdtempSync(join(tmpdir(), "cap-phone-approval-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--local", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", persist,
    ...["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open",
    "--var", "ALIAS_DOMAIN:alias.example.com", "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: ["ignore", "pipe", "pipe"] },
);
let log = "";
child.stdout.on("data", (d) => (log += d));
child.stderr.on("data", (d) => (log += d));
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline || child.exitCode !== null) throw new Error(`wrangler dev did not start:\n${log}`);
  await new Promise((r) => setTimeout(r, 500));
}


// ---------- the test ----------
// The browser is the phone (signed in and unlocked with the master password); this script plays the computer's
// cap-mcp with core's CapClient: it asks, the card shows up, "Approve" is tapped, and the computer opens the vault
// with the sealed key alone. Then a copy (fill) request, approved by HMAC.
const core = await import("../../../packages/core/src/index.ts");
const { CapClient, newDeviceIdentity, newApprovalRequest, approvalCode, openUnlockAnswer } = core;
const browser = await chromium.launch();
const master = "correct horse battery staple 42";
const identity = await newDeviceIdentity();
const waitAnswer = async (pc, id) => {
  for (let i = 0; i < 200; i++) {
    const st = await pc.approvalStatus(id);
    if (st.status !== "pending") return st;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("no answer");
};
try {
  for (const [width, height] of [[1280, 860], [390, 844]]) {
    const ctx = await browser.newContext({ viewport: { width, height }, locale: "en-US", deviceScaleFactor: 1 });
    const page = await ctx.newPage();
    page.on("dialog", (d) => d.accept());
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => m.type() === "error" && !/Failed to load resource/.test(m.text()) && errors.push(m.text()));
    const sent = [];
    page.on("request", (r) => r.url().includes("/api/approvals") && r.method() === "POST" && sent.push(r.postData() ?? ""));

    const me = `phone-${width}-${Date.now()}@example.test`;
    await page.goto(base + "/");
    await page.getByRole("button", { name: "Create an account" }).click();
    await page.getByLabel("Email").fill(me);
    await page.getByLabel("Master password", { exact: true }).fill(master);
    await page.getByLabel("Repeat master password").fill(master);
    await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
    await page.getByTestId("recovery-download").click();
    await page.getByRole("button", { name: "Continue" }).click();
    // #4442: the questions right after sign-up (hosted edition; all optional) are skipped when they are there
    await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("GitHub");
    await page.locator('input[name="item-password"]').fill("pw-GitHub-phone");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: /GitHub/ }).waitFor();

    // the computer: a session of its own (as `cap login` leaves it), locked
    const pc = new CapClient(base);
    await pc.login(me, master);
    const token = pc.token;
    pc.lock();
    const asker = new CapClient(base, token);
    const unlockReq = await newApprovalRequest(identity, { kind: "unlock", device: "office-pc", email: me });
    const { id } = await asker.createApproval(unlockReq.request);
    const card = page.getByTestId("approval-card");
    await card.waitFor({ timeout: 15_000 });
    ok((await card.getAttribute("data-kind")) === "unlock", `${width} the unlock request shows up as a card on the phone`);
    ok((await page.getByTestId("approval-code").textContent()) === (await approvalCode(unlockReq.request)), `${width} the card shows the same code as the computer`);
    ok((await page.getByTestId("approval-device").textContent()) === "office-pc", `${width} the card names the computer`);
    ok(/First request from this computer/.test((await card.textContent()) ?? ""), `${width} a first request asks to compare the code`);
    const box = await card.boundingBox();
    ok(!!box && box.x >= 0 && box.x + box.width <= width + 1, `${width} the card fits the width`);
    ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${width} no sideways scrolling`);
    if (shots) await page.screenshot({ path: join(shots, `approval-unlock-${width}.png`) });
    await page.getByTestId("approval-approve").click();
    await page.getByText("Approved. You can go back to your assistant.").waitFor();
    const st = await waitAnswer(asker, id);
    ok(st.status === "approved" && typeof st.answer?.sealed === "string", `${width} the computer gets a sealed answer`);
    ok(!sent.join("\n").includes(master), `${width} the master password is not in anything the phone sent`);
    const keys = await openUnlockAnswer(id, unlockReq.request, unlockReq.ecdh, st.answer, { pq: unlockReq.pq }); // #3905: v2 answers need the X-Wing seed
    await asker.unlockWithApproval(keys);
    const { items } = await asker.sync();
    ok(items.some((x) => x.body?.title === "GitHub"), `${width} the computer opened the vault without the master password`);

    const gh = items.find((x) => x.body?.title === "GitHub");
    const fillReq = await newApprovalRequest(identity, { kind: "fill", device: "office-pc", email: me, item_id: gh.id, title: "GitHub", field: "password" });
    const f = await asker.createApproval(fillReq.request);
    await page.locator('[data-testid="approval-card"][data-kind="fill"]').waitFor({ timeout: 15_000 });
    const fillText = (await page.locator('[data-testid="approval-card"][data-kind="fill"]').textContent()) ?? "";
    ok(/A computer you remembered on this phone/.test(fillText) && /GitHub/.test(fillText) && /Password/.test(fillText), `${width} the copy request names the item and field, and the computer is remembered`);
    if (shots) await page.screenshot({ path: join(shots, `approval-fill-${width}.png`) });
    await page.locator('[data-testid="approval-card"][data-kind="fill"]').getByTestId("approval-approve").click();
    const fst = await waitAnswer(asker, f.id);
    ok(fst.status === "approved" && (await asker.checkApprovalTag(f.id, fillReq.request, fst.answer)), `${width} the copy approval checks against the vault key`);

    // Japanese
    await page.evaluate(() => localStorage.setItem("cap.lang", "ja"));
    const jaReq = await newApprovalRequest(identity, { kind: "unlock", device: "office-pc", email: me });
    await asker.createApproval(jaReq.request);
    await page.reload();
    // the vault may come back open by itself (kept on this device); else open it again with the master password
    const pw = page.locator('input[type="password"]').first();
    await Promise.race([card.first().waitFor({ timeout: 30_000 }), pw.waitFor({ timeout: 30_000 })]);
    if (await pw.isVisible()) {
      await pw.fill(master);
      await pw.press("Enter");
    }
    await card.first().waitFor({ timeout: 30_000 });
    const ja = (await card.first().textContent()) ?? "";
    ok(/承認する/.test(ja), `${width} the card is translated (${ja.slice(0, 40)})`);
    if (shots) await page.screenshot({ path: join(shots, `approval-ja-${width}.png`) });
    // locking takes the card away
    await page.getByTestId("shell-lock").first().click();
    ok((await card.count()) === 0, `${width} locking removes the card`);
    ok(errors.length === 0, `${width} no page errors (${errors.join(" | ").slice(0, 200)})`);

    // #5163: the sign-in ends on the server while the page stays open (here: every other session is ended from
    // the computer). The page must not go on asking every 4 seconds: one 401, then it stops looking.
    await page.reload();
    const pw2 = page.locator('input[type="password"]').first();
    const lockBtn = page.getByTestId("shell-lock").first();
    await Promise.race([lockBtn.waitFor({ timeout: 30_000 }), pw2.waitFor({ timeout: 30_000 })]);
    if (await pw2.isVisible()) {
      await pw2.fill(master);
      await pw2.press("Enter");
      await lockBtn.waitFor({ timeout: 30_000 });
    }
    const polls = [];
    page.on("response", (r) => new URL(r.url()).pathname === "/api/approvals" && r.request().method() === "GET" && polls.push(r.status()));
    await page.waitForResponse((r) => new URL(r.url()).pathname === "/api/approvals" && r.status() === 200, { timeout: 15_000 });
    const pc2 = new CapClient(base);
    await pc2.login(me, master);
    ok((await pc2.revokeSessions(me, master)) >= 1, `${width} the other sessions are ended from the computer`);
    await page.waitForResponse((r) => new URL(r.url()).pathname === "/api/approvals" && r.status() === 401, { timeout: 15_000 });
    await page.waitForTimeout(13_000); // three more looks at the old pace
    const refused = polls.filter((x) => x === 401).length;
    ok(refused === 1, `${width} after the sign-in ended the page asked for requests once more, not every 4 seconds (401s: ${refused})`);
    await ctx.close();
  }
} finally {
  await browser.close();
  child.kill();
  // Windows keeps the files locked for a moment after wrangler is killed
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }); } catch (e) { console.warn(`temp folder left: ${e.code}`); }
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
