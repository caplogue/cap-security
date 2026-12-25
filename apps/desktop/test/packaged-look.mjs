// Reads the sign-in and lock screens of a packaged app (release/win-unpacked or the installed exe) in Japanese (#3257).
//   CAP_VAULT_ORIGIN=<the server it was built for> node apps/desktop/test/packaged-look.mjs [--exe <path>] [--shots DIR]
// The packaged app always talks to its built-in server, so every request of the page is answered by a local
// `wrangler dev` instead and no name resolves inside the app. Nothing is typed until a marker header proves that: the real server is never written to.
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
const shots = arg("--shots");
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
  children.push(spawn(exe, [`--user-data-dir=${join(tmp, "ud")}`, `--remote-debugging-port=${cdpPort}`, "--lang=ja", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"], { stdio: "ignore", env: { ...process.env, CAP_KEEP_ELEVATION: "1" } }));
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

  await page.getByTestId("signin-passkey").waitFor({ timeout: 30_000 });
  const signin = (await page.getByTestId("signin-passkey").innerText()).trim();
  ok(signin === "パスキーでサインイン", `sign-in screen: ${signin}`);
  if (shots) await page.screenshot({ path: join(shots, "signin.png") });
  const master = "desktop app walnut ferry harbor 2026";
  await page.getByRole("button", { name: "アカウントを作る" }).or(page.locator("p.switch button.link").last()).first().click();
  await page.locator('input[type="email"]').fill(`look-${Date.now()}@example.test`);
  for (const i of await page.locator('form.card input[type="password"]').all()) if (await i.isVisible()) await i.fill(master);
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.locator('form.card button[type="submit"]').click();
  await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
  await page.getByTestId("recovery-download").click();
  await page.getByRole("button", { name: "続ける" }).or(page.getByRole("button", { name: "次へ" })).first().click();
  await page.getByRole("button", { name: "ロック", exact: true }).or(page.getByRole("button", { name: "ロックする" })).first().click();
  await page.getByTestId("locked").waitFor({ timeout: 15_000 });
  const buttons = (await page.locator("main button, form.card button").allInnerTexts()).map((s) => s.trim());
  ok(buttons.includes("パスキーで開く"), `lock screen: ${[...new Set(buttons)].join(" / ")}`);
  ok(!/Windows Hello|Touch ID/.test(await page.locator("body").innerText()), "no Windows Hello / Touch ID on the lock screen");
  if (shots) await page.screenshot({ path: join(shots, "locked.png") });
  await browser.close().catch(() => {});
} catch (e) {
  failures++;
  console.log(`FAIL  ${e.stack ?? e}`);
} finally {
  killTrees(children);
}
process.exit(failures ? 1 : 0);
