// Screenshots of the signed-in screens on a PC and a phone, for a person to look at.
//
//   npm run build -w @cap/web && node apps/web/test/look.mjs DIR [menu entry …]
//
// Registers a throwaway account on a local Worker (wrangler dev, temporary D1), then for each
// menu entry (as it reads in the side menu, "Security/Passkeys" for an entry inside a group)
// saves pc-<n>.png and phone-<n>.png. With no entries it shows every entry of the side menu.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync } from "node:fs";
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
const [dir, ...wanted] = process.argv.slice(2);
if (!dir) throw new Error("usage: look.mjs DIR [menu entry …]");
mkdirSync(dir, { recursive: true });

const persist = mkdtempSync(join(tmpdir(), "cap-look-"));
execFileSync(process.execPath, [wrangler, "d1", "migrations", "apply", "DB", "--local", "--persist-to", persist], { cwd: serverDir, env, stdio: "pipe", maxBuffer: 64 << 20 });
const port = 22000 + Math.floor(Math.random() * 2000);
const child = spawn(
  process.execPath,
  [wrangler, "dev", "--enable-containers=false", "--port", String(port), "--ip", "127.0.0.1", "--local", "--persist-to", persist,
    "--var", `PEPPER:${randomBytes(32).toString("hex")}`, "--var", "SIGNUP:open", "--var", "ALIAS_DOMAIN:alias.example.com",
    // LOOK_CLOUD=1: the hosted edition as it runs (plans on, a free Premium month, no name-server access)
    ...(process.env.LOOK_CLOUD ? ["--var", "CLOUD:1", "--var", "FREE_PREMIUM_DAYS:30"] : []),
    ...[...(process.env.LOOK_CLOUD ? [] : ["CLOUD", "FREE_PREMIUM_DAYS"]), "EMAIL_VERIFY", "ALIAS_POOL_SIZE", "ALIAS_POOL_SKIP", "ALIAS_ROUTE_ZONE_ID", "ALIAS_ROUTE_WORKER", "ALIAS_SENDER", "TURNSTILE_SITE_KEY", "TURNSTILE_ORIGIN", "ONION_ORIGIN", "ONION_RELAY_CERT"].flatMap((k) => ["--var", `${k}:`]),
    "--var", `PUBLIC_ORIGIN:http://localhost:${port}`, "--show-interactive-dev-session=false"],
  { cwd: serverDir, env, stdio: "ignore" },
);
const base = `http://localhost:${port}`;
for (const deadline = Date.now() + 90_000; ; ) {
  try {
    if ((await fetch(`${base}/api/health`)).ok) break;
  } catch {}
  if (Date.now() > deadline) throw new Error("wrangler dev did not start");
  await new Promise((r) => setTimeout(r, 500));
}

const browser = await chromium.launch();
try {
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, acceptDownloads: true })).newPage();
  page.on("pageerror", (e) => console.log("PAGE ERROR", String(e)));
  page.on("dialog", (d) => d.dismiss());
  await page.goto(base + "/");
  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Email").fill(`look-${Date.now()}@example.test`);
  await page.getByLabel("Master password", { exact: true }).fill("amber kettle orbit lantern 4721");
  await page.getByLabel("Repeat master password").fill("amber kettle orbit lantern 4721");
  // audit T-12: a new vault gets a device key by default; this flow uses the password alone
  await page.locator('input[name="register-device-key"]').setChecked(false, { timeout: 3000 }).catch(() => {});
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByTestId("recovery-download").click({ timeout: 60_000 });
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByTestId("items").waitFor({ state: "attached" });
  // LOOK_ITEM=1: one item with a website, so pages that need one (creating an alias) show their form
  if (process.env.LOOK_ITEM) {
    await page.getByRole("button", { name: "New item" }).click();
    await page.getByLabel("Title").fill("Example Bank");
    await page.getByLabel("Website").fill("https://bank.example.org/login");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByTestId("items").getByText("Example Bank").waitFor();
  }
  if (process.env.LOOK_LANG) {
    await page.locator("footer select").first().selectOption(process.env.LOOK_LANG);
    await page.waitForTimeout(800);
  }

  const side = page.locator("aside.side");
  const entries = wanted.length
    ? wanted
    : await side.locator(":scope a.it:not(.sub), details.fold").evaluateAll((els) =>
        els.flatMap((e) =>
          e.tagName === "A"
            ? [e.querySelector(".lb")?.textContent.trim() ?? e.textContent.trim()]
            : [...e.querySelectorAll("a.it.sub")].map((a) => `${e.querySelector("summary .lb").textContent.trim()}/${a.textContent.trim()}`),
        ),
      );
  const open = async (entry) => {
    const [group, sub] = entry.split("/");
    // "@/<name>": an entry of the account menu (top right)
    if (group === "@") {
      await page.getByTestId("account-menu").click();
      await page.locator("details.um .dd").getByRole("link", { name: sub, exact: true }).click();
    } else if (sub) {
      const g = side.locator("details.fold").filter({ has: page.locator("summary .lb", { hasText: new RegExp(`^${group.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) }) });
      if (!(await g.evaluate((d) => d.open))) await g.locator("summary").click();
      await g.getByRole("link", { name: sub, exact: true }).click();
    } else await side.getByRole("link", { name: group, exact: true }).click();
    await page.waitForTimeout(700);
  };
  const both = async (name) => {
    for (const [tag, width, height] of [["pc", 1280, 860], ["phone", 390, 844]]) {
      await page.setViewportSize({ width, height });
      await page.waitForTimeout(400);
      await page.screenshot({ path: join(dir, `${tag}-${name}.png`), fullPage: true });
    }
    await page.setViewportSize({ width: 1280, height: 860 });
  };
  let n = 0;
  for (const entry of entries) {
    // "+alias": a new login made with an alias, from the item editor (setup dialog, settings, the alias filled in)
    if (entry === "+alias") {
      n++;
      await page.setViewportSize({ width: 1280, height: 860 });
      await page.locator("aside.side a.it").first().click();
      await page.locator("#app button.primary").first().click();
      await page.locator('input[name="title"]').waitFor({ timeout: 60_000 });
      await page.locator('input[name="title"]').fill("Example Shop");
      await page.locator('input[name="url"]').fill("shop.example.com");
      await both(`${n}-alias-1-editor`);
      await page.getByTestId("alias-generate").click();
      await page.getByTestId("alias-setup").waitFor();
      await both(`${n}-alias-2-dialog`);
      await page.getByTestId("alias-setup").getByRole("button").last().click();
      await page.locator('input[name="alias-destination"]').fill("me@example.com");
      await both(`${n}-alias-3-settings`);
      await page.getByTestId("alias-settings-save").click();
      await page.getByTestId("alias-generate").waitFor();
      await page.getByTestId("alias-generate").click();
      await page.waitForFunction(() => /@/.test(document.querySelector('input[name="username"]')?.value ?? ""));
      await both(`${n}-alias-4-filled`);
      continue;
    }
    n++;
    const name = `${String(n).padStart(2, "0")}-${entry.replace(/[^A-Za-z0-9]+/g, "_")}`;
    await page.setViewportSize({ width: 1280, height: 860 });
    await open(entry);
    const pad = await page.locator("#app").evaluate((m) => getComputedStyle(m).paddingTop);
    console.log(entry, "padding-top", pad, "h1:", await page.locator("#app h1, #app h2").first().textContent().catch(() => ""));
    console.log("  url", new URL(page.url()).pathname);
    await page.screenshot({ path: join(dir, `pc-${name}.png`), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(400);
    await page.screenshot({ path: join(dir, `phone-${name}.png`), fullPage: true });
  }
  // the account menu, open, on both sizes
  for (const [tag, width, height] of [["pc", 1280, 860], ["phone", 390, 844]]) {
    await page.setViewportSize({ width, height });
    await page.getByTestId("account-menu").click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: join(dir, `${tag}-account-menu.png`) });
    await page.getByTestId("account-menu").click();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator("#navtg").click();
  await page.waitForTimeout(400);
  await page.screenshot({ path: join(dir, "phone-drawer.png") });
} finally {
  await browser.close();
  child.kill();
}
