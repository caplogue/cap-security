// Screen language check in a real browser (Playwright + Chromium) against the
// real Worker (wrangler dev, temporary local D1).
//
//   npm run build -w @cap/web && node apps/web/test/i18n.mjs [--shots DIR]
//
// For every locale other than English, at PC (1280) and phone (390) width:
// - a browser whose language is that locale opens the vault in it
// - walking the main screens (sign in, register, recovery code, list, new item
//   of each kind, sharing, password check, security, lock) leaves no English
//   text without a translation (window.__i18nMisses)
// - user data is never translated: an item titled "Login" keeps its title
// - the language switch goes to English and back in place, without locking
//   the vault, and the choice is remembered
import { spawn, execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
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

const persist = mkdtempSync(join(tmpdir(), "cap-i18n-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 24000 + Math.floor(Math.random() * 2000);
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

const localesDir = join(here, "..", "src", "i18n", "locales");
const locales = readdirSync(localesDir)
  .filter((f) => f.endsWith(".json"))
  .map((f) => ({ code: f.replace(/\.json$/, ""), ...JSON.parse(readFileSync(join(localesDir, f), "utf8")) }));
/** The label a screen shows for a given English source text. */
const L = (loc, en) => loc.strings[en] ?? en;

async function look(page, label, width) {
  await page.waitForTimeout(400);
  if (shots) await page.screenshot({ path: join(shots, `${width}-${label.replace(/\W+/g, "-")}.png`), fullPage: true });
}

const browser = await chromium.launch();
try {
  for (const loc of locales) {
    for (const width of [1280, 390]) {
      const ctx = await browser.newContext({ viewport: { width, height: 860 }, locale: loc.code });
      const page = await ctx.newPage();
      page.on("dialog", (d) => d.accept());
      const tag = `${loc.code} ${width}`;
      const email = `i18n-${loc.code}-${width}-${Date.now()}@example.test`;
      const master = "correct horse battery staple 42";
      await page.goto(base + "/");
      await page.getByRole("heading").first().waitFor();
      ok((await page.evaluate(() => document.documentElement.lang)) === loc.code, `${tag}: the page opens in ${loc.name}`);
      await look(page, `${loc.code}-sign-in`, width);
      await page.getByRole("button", { name: L(loc, "Create an account") }).click();
      await page.getByLabel(L(loc, "Email")).fill(email);
      await page.getByLabel(L(loc, "Master password"), { exact: true }).fill(master);
      await page.getByLabel(L(loc, "Repeat master password")).fill(master);
      await look(page, `${loc.code}-register`, width);
      // audit T-12: a new vault gets a device key by default; this flow uses the password alone
      await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
      await page.getByRole("button", { name: L(loc, "Create account") }).click();
      await page.getByTestId("recovery-code").waitFor({ timeout: 60_000 });
      await look(page, `${loc.code}-recovery`, width);
      await page.getByTestId("recovery-download").click();
      await page.getByRole("button", { name: L(loc, "Continue") }).click();
      const newItem = page.getByRole("button", { name: L(loc, "New item") });
      await newItem.waitFor();

      // a login titled with an English word that has a translation: it must stay as typed
      await newItem.click();
      await page.getByLabel(L(loc, "Title")).fill("Login");
      await page.getByLabel(L(loc, "Username")).fill("alice");
      await page.getByLabel(L(loc, "Website")).fill("https://example.com");
      await look(page, `${loc.code}-new-item`, width);
      await page.getByRole("button", { name: L(loc, "Save") }).click();
      await newItem.waitFor();
      for (const [kind, fill] of [
        ["card", async () => {
          await page.getByLabel(L(loc, "Title")).fill("Main card");
          await page.getByLabel(L(loc, "Card number")).fill("4242 4242 4242 4241");
          await page.getByRole("button", { name: L(loc, "Save") }).click();
          await page.locator(".error:visible").first().waitFor();
          await page.getByLabel(L(loc, "Card number")).fill("4242 4242 4242 4242");
        }],
        ["address", async () => {
          await page.getByLabel(L(loc, "Title")).fill("Home");
          await page.getByLabel(L(loc, "City")).fill("Kyoto");
        }],
        ["note", async () => {
          await page.getByLabel(L(loc, "Title")).fill("Wifi");
          await page.getByLabel(L(loc, "Note"), { exact: true }).fill("Secure note text stays as typed");
        }],
        ["ssh", async () => {
          await page.getByLabel(L(loc, "Title")).fill("Build server");
          // something that is not a key file: the error is translated too
          await page.getByLabel(L(loc, "Private key")).fill("not a key");
          // leave the field first: its complaint appears above Save and moves the button
          await page.getByLabel(L(loc, "Private key")).blur();
          await page.waitForTimeout(300);
          await page.getByRole("button", { name: L(loc, "Save") }).click();
          await page.locator(".error:visible").first().waitFor();
          await page.getByLabel(L(loc, "Private key")).fill("");
          await page.getByRole("button", { name: L(loc, "Generate a new Ed25519 key") }).click();
          await page.waitForFunction(() => /^ssh-ed25519 /.test(document.querySelector('[name="ssh_public_key"]')?.value ?? ""));
          await look(page, `${loc.code}-new-ssh-generated`, width);
          const fp = await page.locator('[name="ssh_fingerprint"]').inputValue();
          ok(/^SHA256:[A-Za-z0-9+/]{43}$/.test(fp), `${tag}: a generated SSH key gets its fingerprint (${fp})`);
          const stale = (await page.locator(".error").allTextContents()).join("").trim();
          ok(stale === "", `${tag}: the complaint about the old key is gone once a key is generated (${stale})`);
        }],
        ["env", async () => {
          await page.getByLabel(L(loc, "Title")).fill("Prod API");
          const vars = page.getByLabel(L(loc, "Variables (.env)"));
          await vars.fill("API_KEY=abc\nnot a pair");
          await page.getByRole("button", { name: L(loc, "Save") }).click();
          await page.locator(".error:visible").first().waitFor();
          const msg = (await page.locator(".error:visible").first().textContent()) ?? "";
          ok(/2/.test(msg), `${tag}: a broken .env line is reported with its line number (${msg})`);
          await look(page, `${loc.code}-new-env-error`, width);
          await vars.fill("API_KEY=abc\nDB_URL=postgres://u:p@h/db");
        }],
      ]) {
        await newItem.click();
        await page.getByLabel(L(loc, "Type")).selectOption(kind);
        await page.waitForTimeout(200);
        await look(page, `${loc.code}-new-${kind}`, width);
        await fill();
        await page.getByRole("button", { name: L(loc, "Save") }).click();
        await newItem.waitFor();
      }
      const titles = await page.getByTestId("items").locator(".title").allTextContents();
      ok(titles.includes("Login"), `${tag}: an item titled "Login" keeps its title (${titles.join(", ")})`);
      await look(page, `${loc.code}-list`, width);

      // the menu holds links (Sharing is in the account menu, Security is a group): open each screen by path
      const visit = (path) =>
        page.evaluate((p) => {
          history.pushState(null, "", p);
          dispatchEvent(new PopStateEvent("popstate"));
        }, path);
      for (const [path, nav, heading] of [["/sharing", "Sharing", "Your contact code"], ["/check", "Check", "Password check"], ["/security/passkeys", "Security", "Passkeys"]]) {
        await visit(path);
        await page.getByRole("heading", { name: L(loc, heading), exact: true }).first().waitFor();
        await page.waitForTimeout(1500);
        await look(page, `${loc.code}-${nav}`, width);
        await visit("/items");
        await newItem.waitFor();
      }

      // switch to English and back, in place
      await page.locator("footer.lang select").selectOption("en");
      await page.getByRole("button", { name: "New item" }).waitFor({ timeout: 5000 });
      ok(true, `${tag}: switching to English changes the screen without locking`);
      await page.locator("footer.lang select").selectOption(loc.code);
      await newItem.waitFor({ timeout: 5000 });
      ok((await page.evaluate(() => localStorage.getItem("cap.lang"))) === loc.code, `${tag}: the choice is remembered`);

      await page.getByRole("button", { name: L(loc, "Lock") }).first().click();
      await page.getByTestId("locked").waitFor();
      await look(page, `${loc.code}-locked`, width);

      const misses = await page.evaluate(() => window.__i18nMisses());
      ok(misses.length === 0, `${tag}: no English left untranslated${misses.length ? " — " + misses.map((m) => JSON.stringify(m)).join(" | ") : ""}`);
      await ctx.close();
    }
  }
  // English stays English for an English browser
  const ctx = await browser.newContext({ locale: "en-US" });
  const page = await ctx.newPage();
  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).waitFor();
  ok((await page.evaluate(() => document.documentElement.lang)) === "en", "en: an English browser gets English");
  await ctx.close();
} finally {
  await browser.close();
  child.kill();
  try { rmSync(persist, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); } catch {}
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);
