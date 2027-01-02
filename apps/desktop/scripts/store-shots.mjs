// Store screenshots of the Windows app (apps/desktop/store/screenshots/<lang>-<n>-<name>.png, 1920x1080).
//   CAP_VAULT_ORIGIN=<the server the exe was built for> node apps/desktop/scripts/store-shots.mjs [--lang ja|en] [--exe <path>] [--shots DIR]
// Opens the packaged app (release/win-unpacked) with an empty profile, answers every request of its page from a
// local `wrangler dev` (as test/packaged-look.mjs does), makes a demo account with demo logins and takes the pictures.
// Nothing is typed until a marker header proves the page reaches only the local server: the real server is never written to.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { killTrees } from "../../server/test/procs.mjs";

const { chromium } = createRequire(import.meta.url)("playwright");
const app = join(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (n) => (process.argv.includes(n) ? process.argv[process.argv.indexOf(n) + 1] : "");
const exe = arg("--exe") || join(app, "release", "win-unpacked", "CAP SECURITY.exe");
const lang = arg("--lang") || "ja";
const shots = arg("--shots") || join(app, "store", "screenshots");
if (shots) mkdirSync(shots, { recursive: true });
const origin = new URL(process.env.CAP_VAULT_ORIGIN || "").origin; // the server the exe was built for
const server = join(app, "..", "server");
const wrangler = join(app, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };
const tmp = mkdtempSync(join(tmpdir(), "cap-look-"));
const port = 26000 + Math.floor(Math.random() * 1000);
const cdpPort = port + 1000;
const children = [];
let failures = 0;
const ok = (c, m) => (console.log(`${c ? "PASS" : "FAIL"}  ${m}`), c || failures++);

try {
  execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", tmp], { cwd: server, env, stdio: "pipe", maxBuffer: 64 << 20 });
  const blank = ["EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"];
  children.push(spawn(process.execPath, [wrangler, "dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", tmp,
    ...blank.flatMap((k) => ["--var", `${k}:`]), "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", `PUBLIC_ORIGIN:${origin}`,
    "--show-interactive-dev-session=false", "--enable-containers=false"], { cwd: server, env, stdio: "ignore" }));
  const local = `http://127.0.0.1:${port}`;
  const until = async (what, f, ms = 60_000) => {
    for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 300))) {
      const v = await Promise.resolve().then(f).catch(() => null);
      if (v) return v;
    }
    throw new Error(`timed out: ${what}`);
  };
  await until("wrangler dev", async () => (await fetch(`${local}/api/health`)).ok);
  children.push(spawn(exe, [`--user-data-dir=${join(tmp, "ud")}`, `--remote-debugging-port=${cdpPort}`, `--lang=${arg("--lang") || "ja"}`, "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"], { stdio: "ignore", env: { ...process.env, CAP_KEEP_ELEVATION: "1" } }));
  const browser = await until("the app", () => chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`));
  const ctx = browser.contexts()[0];
  const page = await until("the window", () => ctx.pages().find((p) => p.url().startsWith(origin)));
  page.on("dialog", (d) => d.accept());
  // the app answers its own origin inside the main process, out of reach of page.route: the page's fetch is replaced
  await page.exposeFunction("capLocal", async (path, method, headers, body) => {
    const r = await fetch(local + path, { method, headers: { ...headers, origin }, body: body ? Buffer.from(body, "base64") : undefined });
    return { status: r.status, headers: [...r.headers].filter(([k]) => k !== "content-encoding" && k !== "set-cookie"), body: Buffer.from(await r.arrayBuffer()).toString("base64") };
  });
  await page.addInitScript(() => {
    globalThis.fetch = async (input, init) => {
      const q = new Request(input, init);
      const b = new Uint8Array(await q.arrayBuffer());
      const r = await globalThis.capLocal(q.url.slice(location.origin.length), q.method, Object.fromEntries(q.headers), btoa(Array.from(b, (c) => String.fromCharCode(c)).join("")));
      const body = Uint8Array.from(atob(r.body), (c) => c.charCodeAt(0));
      return new Response([204, 304].includes(r.status) ? null : body, { status: r.status, headers: [...r.headers, ["x-cap-local", "1"]] });
    };
  });
  await page.reload();
  const marked = await page.evaluate(async () => (await fetch("/api/health", { cache: "no-store" })).headers.get("x-cap-local"));
  if (marked !== "1") throw new Error("the page still reaches the real server: stopped before typing anything");

  // ---- shots ----
  // Demo account and demo logins only (example.com); the pictures never show a real vault.
  const W = 1920, H = 1080; // the Store takes desktop screenshots of 1366x768 or larger (PNG)
  await page.setViewportSize({ width: W, height: H });
  await page.getByTestId("signin-passkey").waitFor({ timeout: 30_000 });
  const n = { i: 0 };
  const shot = async (name) => {
    await page.evaluate(() => (window.scrollTo(0, 0), document.activeElement?.blur?.()));
    await page.waitForTimeout(400);
    const file = join(shots, `${lang}-${++n.i}-${name}.png`);
    await page.screenshot({ path: file });
    console.log(file);
  };
  await shot("signin");
  const master = "desktop app walnut ferry harbor 2026";
  await page.locator("p.switch button.link").last().click();
  await page.locator('input[type="email"]').fill("demo@example.com");
  for (const i of await page.locator('form.card input[type="password"]').all()) if (await i.isVisible()) await i.fill(master);
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.locator('form.card button[type="submit"]').click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await page.getByTestId("recovery-download").click();
  await page.locator("button").filter({ hasText: /^(続ける|次へ|Continue)$/ }).first().click();
  await page.getByTestId("onboarding-skip").click({ timeout: 5000 }).catch(() => {});
  const newItem = page.locator("button").filter({ hasText: /^(New item|新しいアイテム)$/ }).first();
  const save = page.locator("button").filter({ hasText: /^(Save|保存)$/ }).first();
  const demo = [
    ["Example Bank", "Finance", "demo.user", "https://bank.example.com"],
    ["Example Mail", "Personal", "demo@example.com", "https://mail.example.com"],
    ["Example Shop", "Shopping", "demo@example.com", "https://shop.example.com"],
    ["Example Cloud", "Work", "demo.user@example.com", "https://cloud.example.com"],
    ["Example Travel", "Personal", "demo@example.com", "https://travel.example.com"],
    ["Example Streaming", "Personal", "demo@example.com", "https://video.example.com"],
  ];
  for (const [title, folder, user, url] of demo) {
    await newItem.click();
    await page.locator('input[name="title"]').fill(title);
    await page.locator('input[name="folder"]').fill(folder);
    await page.locator('input[name="username"]').fill(user);
    await page.locator('input[name="item-password"]').fill(`demo-${randomBytes(9).toString("base64url")}`);
    await page.locator('input[name="url"]').fill(url);
    if (title === demo.at(-1)[0]) {
      // the form, with the password hidden as it is by default
      await page.locator('textarea[name="notes"]').fill(lang === "ja" ? "見本のアイテムです。" : "A demo item.");
      await shot("new-item");
    }
    await save.click();
    await page.getByTestId("items").getByText(title, { exact: true }).waitFor({ timeout: 20_000 });
  }
  await page.locator("button").filter({ hasText: /^(Not now|今回はしない)$/ }).first().click({ timeout: 3000 }).catch(() => {});
  await shot("items");
  await page.getByTestId("items").getByText("Example Bank", { exact: true }).click();
  await page.waitForTimeout(1200);
  await shot("item");
  // no checkup picture: it asks Have I Been Pwned, which this run cannot reach
  await page.getByTestId("shell-lock").click();
  await page.getByTestId("locked").waitFor({ timeout: 15_000 });
  await shot("locked");
  await browser.close().catch(() => {});
} catch (e) {
  failures++;
  console.log(`FAIL  ${e.stack ?? e}`);
} finally {
  killTrees(children);
}
process.exit(failures ? 1 : 0);
