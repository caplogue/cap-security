// How long the web vault takes on the real instance, the way the holder uses it (#2462, #3356 / 点検「時間」P11・T6).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<test- key: accounts, invites> node apps/web/test/prod-login-timing.mjs \
//     [--vaults N] [--items N] [--path signin,unlock,open] [--runs N] [--max MS] [--cpu 4]
//
// Sets up a throwaway account (@example.test, password only, no device key) with @cap/core in Node: N vaults
// in all (the personal one and N-1 shared vaults it owns) and the items spread over them (batched, as an import
// is). Then, in Chromium at PC width, times each path R times:
//   signin  sign out → Sign in → the list shows the first item
//   unlock  the top bar's Lock → Unlock → the list
//   open    open the page again while signed in (a new load of /) → the first screen, and on to the list
//           (unlocking when the page asks for it)
// and prints, per run, the total, the first screen (open), the API requests in between (start → end ms) and the
// Cf-Placement the answers carried (where the Worker ran: remote-HKG, remote-WAW, local-…). At the end a table:
// path × place → runs, median, max. --max MS: exit 1 when a run's total is over MS. --cpu slows the page's CPU
// (DevTools throttling) to stand in for a phone. The account is deleted at the end (its shared vaults with it);
// if that fails, the admin deletes it by the run's invite.
// --second totp (a second step at sign-in) is not here yet: it needs a TOTP set up on the throwaway account.
// --budget (#3358): the median of each path, over all its runs, against docs/speed-budget.json (the column its
// `phase` names: web.signin, web.unlock, and web.open for the first screen); exit 1 when one is over.
// CAP_SPEED_BUDGET=<file> reads another table (to see it fail).
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import "./selftest.mjs";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { CapClient } from "@cap/core";
const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const argv = process.argv;
const arg = (n, d) => { const i = argv.indexOf(n); return i > 0 ? Number(argv[i + 1]) : d; };
const sarg = (n, d) => { const i = argv.indexOf(n); return i > 0 ? argv[i + 1] : d; };
const nItems = Math.max(1, arg("--items", 1)), nVaults = Math.max(1, arg("--vaults", 1)), runs = arg("--runs", 3), cpu = arg("--cpu", 1), max = arg("--max", 0);
const paths = sarg("--path", "signin,unlock,open").split(",").filter(Boolean);
for (const p of paths) if (!["signin", "unlock", "open"].includes(p)) throw new Error(`--path: ${p}? (signin, unlock, open)`);
if (argv.includes("--second")) console.log("note: --second totp is not supported yet; timing without a second step");
const H = { authorization: `Bearer ${admin}` };
/** #3358: the limits in seconds per path (null without --budget) */
const budget = (() => {
  if (!argv.includes("--budget")) return null;
  const b = JSON.parse(readFileSync(process.env.CAP_SPEED_BUDGET ?? new URL("../../../docs/speed-budget.json", import.meta.url), "utf8"));
  const col = (k) => { const v = b.seconds?.[k]?.[b.phase]; if (typeof v !== "number") throw new Error(`speed-budget.json: no ${k}.${b.phase}`); return v; };
  return { phase: b.phase, signin: col("web.signin"), unlock: col("web.unlock"), open: col("web.open") };
})();

const h = await (await fetch(base + "/api/health")).json();
let invite = null;
if (h.signup === "invite" || (h.signup === "open" && h.turnstile === true)) {
  const r = await fetch(base + "/api/admin/invites", { method: "POST", headers: { ...H, "content-type": "application/json" }, body: JSON.stringify({ ttl_seconds: 3600, note: "#3356 login timing (deleted with its account)" }) });
  if (r.status !== 201) throw new Error(`invite ${r.status}`);
  invite = await r.json();
}
const email = `prodcheck-timing-${Date.now()}@example.test`;
const master = `timing ${crypto.randomUUID()} ${Date.now()}`;
const first = "Timing item 0000";
let registered = false;
const results = []; // { path, place, total, screen }
const byPlace = new Map(); // Cf-Placement → request ms (every /api/ request of every run)
let over = 0;

// ---------- set up in Node ----------
const setup = new CapClient(base);
const ts = Date.now();
await setup.register(email, master, undefined, invite?.code);
registered = true;
await setup.login(email, master);
// #4442: the questions right after sign-up would stand in front of the list: marked as skipped (404 = no such form there)
await setup.request("POST", "/api/forms/onboarding", { skip: true }).catch((e) => { if (e?.status !== 404) throw e; });
await setup.sync();
const vaultIds = [undefined];
for (let v = 1; v < nVaults; v++) vaultIds.push(await setup.createSharedVault());
const per = Math.ceil(nItems / nVaults);
for (let v = 0, i = 0; v < nVaults && i < nItems; v++) {
  const bodies = [];
  for (let k = 0; k < per && i < nItems; k++, i++)
    bodies.push({ body: { title: `Timing item ${String(i).padStart(4, "0")}`, username: `user${i}@example.org`, password: crypto.randomUUID(), url: `https://site${i}.example.org/login` } });
  await setup.importItems(bodies, vaultIds[v]);
}
const check = await setup.sync();
const live = check.items.filter((x) => !x.deleted).length;
await setup.logout();
console.log(`set up: ${nVaults} vault(s), ${live} item(s) in ${Math.round((Date.now() - ts) / 1000)} s (asked ${nItems})`);

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "en-US" });
const pg = await ctx.newPage();
pg.on("dialog", (d) => d.accept());
// #4059: the page notes by itself when a screen appears (ms from the start of the navigation). Playwright's waitFor
// looks again only after 0, 20, 50, 100, 100 and then every 500 ms: timed by it, a screen reads up to 500 ms late
await pg.addInitScript((first) => {
  const seen = () => {
    const shown = (e) => !!e && e.getClientRects().length > 0;
    const items = document.querySelector('[data-testid="items"]');
    const what = shown(items) && items.textContent.includes(first) ? "list"
      : shown(document.querySelector('[data-testid="locked"]')) ? "locked"
      : shown(document.querySelector('input[autocomplete^="username"], input[type="email"]')) ? "sign-in" : null;
    if (what) { window.__capFirstScreen = { what, at: Math.round(performance.now()) }; mo.disconnect(); }
  };
  const mo = new MutationObserver(seen);
  mo.observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
}, first);
if (cpu > 1) await (await ctx.newCDPSession(pg)).send("Emulation.setCPUThrottlingRate", { rate: cpu });
// #4059: looked for at every frame (waitFor would read it up to 500 ms late, see above)
const list = () => pg.waitForFunction((first) => {
  const e = document.querySelector('[data-testid="items"]');
  return !!e && e.getClientRects().length > 0 && e.textContent.includes(first);
}, first, { polling: "raf", timeout: 120_000 });
const signIn = async () => {
  await pg.getByLabel("Email").fill(email);
  await pg.getByLabel("Master password").fill(master);
  await pg.getByRole("button", { name: "Sign in", exact: true }).click();
};
const unlock = async () => {
  await pg.getByLabel("Master password").fill(master);
  await pg.getByRole("button", { name: "Unlock", exact: true }).click();
};

/** times fn (t0 = just before it), with the API requests and the Cf-Placement of the answers */
async function timed(path, fn) {
  const reqs = [];
  const places = new Map();
  let t0 = 0;
  const onReq = (q) => { if (q.url().startsWith(base + "/api/")) reqs.push({ q, s: Date.now() - t0 }); };
  const onFin = (q) => { const x = reqs.find((y) => y.q === q); if (x) x.e = Date.now() - t0; };
  const onRes = (r) => {
    if (!r.url().startsWith(base + "/api/")) return;
    const p = r.headers()["cf-placement"] ?? "none";
    places.set(p, (places.get(p) ?? 0) + 1);
    const x = reqs.find((y) => y.q === r.request());
    if (x) x.place = p;
  };
  pg.on("request", onReq); pg.on("requestfinished", onFin); pg.on("requestfailed", onFin); pg.on("response", onRes);
  t0 = Date.now();
  const out = (await fn(t0)) ?? {};
  const total = Date.now() - t0;
  await pg.waitForTimeout(1000);
  pg.off("request", onReq); pg.off("requestfinished", onFin); pg.off("requestfailed", onFin); pg.off("response", onRes);
  const ranked = [...places.entries()].sort((a, b) => b[1] - a[1]);
  const place = ranked.map(([p, n]) => (places.size > 1 ? `${p}×${n}` : p)).join("+") || "none";
  for (const x of reqs) if (x.place && x.e !== undefined) byPlace.set(x.place, [...(byPlace.get(x.place) ?? []), x.e - x.s]);
  // the run is filed under the place most of its answers came from
  results.push({ path, place: ranked[0]?.[0] ?? "none", mixed: places.size > 1, total, screen: out.screen });
  const bad = max > 0 && total > max;
  if (bad) over++;
  console.log(`${path} run ${results.filter((x) => x.path === path).length}: ${total} ms${out.screen !== undefined ? ` (first screen ${out.screen} ms, ${out.what})` : ""} · place ${place} · vaults ${nVaults} · items ${live} · cpu x${cpu}${bad ? `  OVER --max ${max}` : ""}`);
  for (const x of reqs) {
    const u = new URL(x.q.url());
    // a request still open (a sync that had not answered) never gives its response: do not wait for it
    const size = x.e === undefined ? "?" : await Promise.race([x.q.response().then((s) => s?.headers()["content-length"] ?? "?").catch(() => "?"), new Promise((r) => setTimeout(() => r("?"), 2000))]);
    console.log(`  ${String(x.s).padStart(6)} → ${String(x.e ?? "-").padStart(6)}  ${x.q.method()} ${u.pathname}${u.search ? "?…" : ""} ${size}B ${x.place ?? ""}`);
  }
}

try {
  await pg.goto(base + "/");
  await pg.getByLabel("Email").waitFor({ timeout: 60_000 });
  await signIn();
  await list();
  for (const path of paths)
    for (let r = 0; r < runs; r++) {
      if (path === "signin") {
        await pg.getByTestId("account-menu").click();
        await pg.getByRole("button", { name: "Sign out", exact: true }).click();
        await pg.getByLabel("Email").waitFor();
        await timed("signin", async () => { await signIn(); await list(); });
      } else if (path === "unlock") {
        await pg.getByTestId("shell-lock").click();
        await pg.getByTestId("locked").waitFor({ timeout: 30_000 });
        await pg.getByLabel("Master password").fill(master);
        await timed("unlock", async () => { await pg.getByRole("button", { name: "Unlock", exact: true }).click(); await list(); });
      } else {
        await timed("open", async (t0) => {
          await pg.goto(base + "/");
          const items = pg.getByTestId("items").getByText(first), locked = pg.getByTestId("locked"), form = pg.getByLabel("Email");
          await items.or(locked).or(form).first().waitFor({ timeout: 60_000 });
          const waited = Date.now() - t0;
          const noted = await pg.evaluate(() => window.__capFirstScreen ?? null);
          if (!noted) throw new Error("open: the page did not note its first screen");
          const screen = noted.at;
          console.log(`  first screen noted by the page at ${screen} ms (waitFor saw it at ${waited} ms)`);
          const what = (await items.isVisible()) ? "list" : (await locked.isVisible()) ? "locked" : "sign-in";
          if (what === "locked") await unlock();
          if (what === "sign-in") await signIn();
          await list();
          return { screen, what };
        });
      }
    }
  // ---------- the table ----------
  const med = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor((s.length - 1) / 2)]; };
  console.log(`\nruns by the place most of their answers came from (mixed = some answers from another place)`);
  console.log(`| path | place | runs | median ms | max ms |${paths.includes("open") ? " first screen (median) |" : ""}\n|---|---|---|---|---|${paths.includes("open") ? "---|" : ""}`);
  const keys = [...new Set(results.map((x) => `${x.path}\t${x.place}`))];
  for (const k of keys) {
    const [path, place] = k.split("\t");
    const xs = results.filter((x) => x.path === path && x.place === place);
    const sc = xs.map((x) => x.screen).filter((x) => x !== undefined);
    console.log(`| ${path} | ${place}${xs.some((x) => x.mixed) ? ` (mixed ${xs.filter((x) => x.mixed).length})` : ""} | ${xs.length} | ${med(xs.map((x) => x.total))} | ${Math.max(...xs.map((x) => x.total))} |${paths.includes("open") ? ` ${sc.length ? med(sc) : "-"} |` : ""}`);
  }
  console.log(`\nevery API request by Cf-Placement\n| place | requests | median ms | p90 ms |\n|---|---|---|---|`);
  for (const [place, ms] of [...byPlace.entries()].sort((a, b) => b[1].length - a[1].length)) {
    const s2 = [...ms].sort((x, y) => x - y);
    console.log(`| ${place} | ${ms.length} | ${med(ms)} | ${s2[Math.min(s2.length - 1, Math.floor(s2.length * 0.9))]} |`);
  }
} finally {
  await browser.close();
  if (registered) {
    try {
      const c = new CapClient(base);
      await c.login(email, master);
      await c.deleteAccount(email, master, email);
      registered = false;
      console.log("throwaway account deleted (its shared vaults with it)");
    } catch (e) {
      const inv = invite && (await (await fetch(base + "/api/admin/invites", { headers: H })).json().catch(() => ({ invites: [] }))).invites.find((x) => x.id === invite.id);
      const d = inv?.used_by ? await fetch(`${base}/api/admin/accounts/${encodeURIComponent(inv.used_by)}`, { method: "DELETE", headers: H }) : null;
      console.log(d?.status === 200 ? "throwaway account deleted by the admin" : `LEFT BEHIND  ${email} (${String(e).slice(0, 120)}; delete it by hand)`);
      if (d?.status !== 200) process.exitCode = 1;
    }
  }
}
if (over) {
  console.log(`${over} run(s) over --max ${max} ms`);
  process.exitCode = 1;
}
if (budget) {
  // #3358: the median of every run of a path (whatever place it ran in); open is judged by its first screen
  const med = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor((s.length - 1) / 2)]; };
  let bad = 0;
  for (const path of paths) {
    const xs = results.filter((x) => x.path === path).map((x) => (path === "open" ? x.screen : x.total)).filter((x) => x !== undefined);
    if (!xs.length) { console.log(`BUDGET web.${path}: no run`); bad++; continue; }
    const m = med(xs), lim = budget[path] * 1000;
    const ok = m <= lim;
    if (!ok) bad++;
    console.log(`BUDGET web.${path}${path === "open" ? " (first screen)" : ""}: median ${m} ms of ${xs.length} ${ok ? "≤" : "OVER"} ${lim} ms (${budget.phase})`);
  }
  if (bad) {
    console.log(`${bad} path(s) over docs/speed-budget.json`);
    process.exitCode = 1;
  }
}
