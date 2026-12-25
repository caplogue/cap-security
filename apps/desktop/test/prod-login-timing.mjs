// How long a master-password sign-in takes in the Windows (Electron) app against the real instance (#2466).
//
//   npm run web -w @cap/desktop && BASE=https://vault.example.com ADMIN_TOKEN=<invites scope> node apps/desktop/test/prod-login-timing.mjs [--vaults N] [--items N] [--runs N] [--max MS]
//
// #3356: --vaults N = the personal vault and N-1 shared vaults (items spread over them, batched as an import);
// each run prints the Cf-Placement the answers carried; --max MS exits 1 when a run is over MS.
//
// Starts the app from source pointed at BASE (CAP_VAULT_ORIGIN), drives its window over the DevTools
// protocol (as desktop.mjs does) and signs a throwaway account (@example.test, password only, made beforehand
// with @cap/core: the app's sign-up needs the Turnstile frame) // in R times: "Sign in" pressed → the list shows the item, and the API requests in between.
// Deletes the account at the end. A fresh --user-data-dir keeps it apart from an installed app that is running
// (the single-instance lock would otherwise end this one at once).
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CapClient, newId } from "@cap/core";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const electronPath = require("electron");
const appDir = join(dirname(fileURLToPath(import.meta.url)), "..");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? Number(process.argv[i + 1]) : d; };
const nItems = arg("--items", 1), runs = arg("--runs", 3), nVaults = Math.max(1, arg("--vaults", 1)), max = arg("--max", 0);
let over = 0;

const h = await (await fetch(base + "/api/health")).json();
let invite;
if (h.signup === "invite" || (h.signup === "open" && h.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" }, body: JSON.stringify({ ttl_seconds: 3600, note: "#2466 desktop login timing (deleted with its account)" }) });
  if (r.status !== 201) throw new Error(`invite ${r.status}`);
  invite = (await r.json()).code;
}
const email = `prodcheck-desktiming-${Date.now()}@example.test`;
const master = `timing ${crypto.randomUUID()} ${Date.now()}`;

let registered = false;
{
  const setup = new CapClient(base);
  await setup.register(email, master, undefined, invite);
  registered = true;
  await setup.login(email, master);
  await setup.sync();
  const vaultIds = [undefined];
  for (let v = 1; v < nVaults; v++) vaultIds.push(await setup.createSharedVault());
  const per = Math.ceil(Math.max(1, nItems) / nVaults);
  for (let v = 0, i = 0; v < nVaults && i < Math.max(1, nItems); v++) {
    const bodies = [];
    for (let k = 0; k < per && i < Math.max(1, nItems); k++, i++) bodies.push({ body: { title: `Timing item ${String(i).padStart(4, "0")}`, username: `user${i}@example.org`, url: `https://site${i}.example.org/login` } });
    await setup.importItems(bodies, vaultIds[v]);
  }
  await setup.logout();
}

const appEnv = { ...process.env, CAP_VAULT_ORIGIN: base };
delete appEnv.ELECTRON_RUN_AS_NODE;
const cdpPort = 25100 + Math.floor(Math.random() * 1000);
let out = "";
const proc = spawn(electronPath, [appDir, `--remote-debugging-port=${cdpPort}`, "--lang=en-US", `--user-data-dir=${mkdtempSync(join(tmpdir(), "cap-desk-timing-"))}`], { env: appEnv, stdio: ["ignore", "pipe", "pipe"] });
proc.stdout.on("data", (d) => (out += d));
proc.stderr.on("data", (d) => (out += d));

const totals = [];
try {
  let browser;
  for (const deadline = Date.now() + 60_000; ; ) {
    try {
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
      break;
    } catch {
      if (Date.now() > deadline || proc.exitCode !== null) throw new Error(`the app did not open its window:\n${out}`);
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  const ctx = browser.contexts()[0];
  let pg = ctx.pages().find((p) => p.url().startsWith(base));
  for (let i = 0; !pg && i < 100; i++) {
    await new Promise((r) => setTimeout(r, 200));
    pg = ctx.pages().find((p) => p.url().startsWith(base));
  }
  if (!pg) throw new Error(`no vault page: ${ctx.pages().map((p) => p.url())}\n${out}`);
  const errors = [];
  pg.on("pageerror", (e) => errors.push(String(e)));
  pg.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  pg.on("dialog", (d) => d.accept());

  await pg.getByRole("button", { name: "I already have an account" }).or(pg.getByRole("link", { name: "I already have an account" })).or(pg.getByRole("button", { name: "Sign in", exact: true })).first().waitFor({ timeout: 30_000 });
  if (!(await pg.getByRole("button", { name: "Sign in", exact: true }).isVisible().catch(() => false))) await pg.getByText("I already have an account").first().click();
  for (let r = 0; r < runs; r++) {
    if (r > 0) {
      await pg.getByTestId("account-menu").click();
      await pg.getByRole("button", { name: "Sign out", exact: true }).click();
    }
    await pg.getByLabel("Email").waitFor();
    await pg.getByLabel("Email").fill(email);
    await pg.getByLabel("Master password").fill(master);
    const reqs = [];
    const t0 = Date.now();
    const onReq = (q) => { if (q.url().startsWith(base + "/api/")) reqs.push({ q, s: Date.now() - t0 }); };
    const onFin = (q) => { const x = reqs.find((y) => y.q === q); if (x) x.e = Date.now() - t0; };
    const places = new Set();
    const onRes = (r) => { if (r.url().startsWith(base + "/api/")) places.add(r.headers()["cf-placement"] ?? "none"); };
    pg.on("request", onReq); pg.on("requestfinished", onFin); pg.on("requestfailed", onFin); pg.on("response", onRes);
    await pg.getByRole("button", { name: "Sign in", exact: true }).click();
    await pg.getByTestId("items").getByText("Timing item 0000").waitFor({ timeout: 120_000 });
    const total = Date.now() - t0;
    totals.push(total);
    await pg.waitForTimeout(1500);
    pg.off("request", onReq); pg.off("requestfinished", onFin); pg.off("requestfailed", onFin); pg.off("response", onRes);
    const bad = max > 0 && total > max;
    if (bad) over++;
    console.log(`run ${r + 1}: click → list ${total} ms (desktop, vaults ${nVaults}, items ${nItems}) · place ${[...places].join("+")}${bad ? `  OVER --max ${max}` : ""}`);
    for (const x of reqs) {
      const u = new URL(x.q.url());
      console.log(`  ${String(x.s).padStart(6)} → ${String(x.e ?? "-").padStart(6)}  ${x.q.method()} ${u.pathname}${u.search ? "?…" : ""}`);
    }
  }
  const sorted = [...totals].sort((a, b) => a - b);
  console.log(`median ${sorted[Math.floor(sorted.length / 2)]} ms`);
  console.log(errors.length ? `JS errors: ${errors.join(" | ")}` : "JS errors: 0");
  if (over) {
    console.log(`${over} run(s) over --max ${max} ms`);
    process.exitCode = 1;
  }
} finally {
  proc.kill();
  try {
    const c = new CapClient(base);
    await c.login(email, master);
    await c.deleteAccount(email, master, email);
    registered = false;
    console.log("throwaway account deleted");
  } catch (e) {
    console.log(`delete: ${e}`);
  }
  if (registered) {
    console.log(`LEFT BEHIND  ${email} (delete it by hand)`);
    process.exitCode = 1;
  }
}
