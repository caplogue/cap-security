// How long the extension's unlock takes against the real instance (#2466, follow-up of #2462).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<invites scope> node apps/extension/test/prod-unlock-timing.mjs [--vaults N] [--items N] [--runs N] [--max MS]
//
// #3356: --vaults N = the personal vault and N-1 shared vaults (items spread over them, batched as an import);
// each run prints the Cf-Placement the answers carried; --max MS exits 1 when a run is over MS.
//
// The extension's background (background.ts openVault) does client.login() then sync(): the same
// @cap/core calls run here in Node, on a throwaway account (@example.test, password only, no device key),
// timing each request and the key derivation (prelogin answer → login request). Deletes the account at the end.
import { CapClient, newId } from "@cap/core";

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? Number(process.argv[i + 1]) : d; };
const nItems = arg("--items", 1), runs = arg("--runs", 3), nVaults = Math.max(1, arg("--vaults", 1)), max = arg("--max", 0);
let over = 0;

let t0 = 0;
let log = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === "string" ? input : input.url);
  const s = performance.now() - t0;
  const r = await realFetch(input, init);
  log.push({ s, e: performance.now() - t0, what: `${init?.method ?? "GET"} ${url.pathname}`, place: r.headers.get("cf-placement") ?? "none" });
  return r;
};

const h = await (await realFetch(base + "/api/health")).json();
let invite;
if (h.signup === "invite" || (h.signup === "open" && h.turnstile === true)) {
  const r = await realFetch(base + "/api/admin/invites", { method: "POST", headers: { authorization: `Bearer ${admin}`, "content-type": "application/json" }, body: JSON.stringify({ ttl_seconds: 3600, note: "#2466 extension unlock timing (deleted with its account)" }) });
  if (r.status !== 201) throw new Error(`invite ${r.status}`);
  invite = (await r.json()).code;
}
const email = `prodcheck-exttiming-${Date.now()}@example.test`;
const master = `timing ${crypto.randomUUID()} ${Date.now()}`;
const setup = new CapClient(base);
let registered = false;
const totals = [];
try {
  await setup.register(email, master, undefined, invite);
  registered = true;
  await setup.login(email, master);
  await setup.sync();
  const vaultIds = [undefined];
  for (let v = 1; v < nVaults; v++) vaultIds.push(await setup.createSharedVault());
  const per = Math.ceil(Math.max(1, nItems) / nVaults);
  for (let v = 0, i = 0; v < nVaults && i < nItems; v++) {
    const bodies = [];
    for (let k = 0; k < per && i < nItems; k++, i++) bodies.push({ body: { title: `Timing item ${String(i).padStart(4, "0")}`, username: `user${i}@example.org`, url: `https://site${i}.example.org/login` } });
    await setup.importItems(bodies, vaultIds[v]);
  }
  await setup.logout();
  for (let r = 0; r < runs; r++) {
    const c = new CapClient(base);
    c.bindSessions = true;
    log = [];
    t0 = performance.now();
    await c.login(email, master);
    await c.sync();
    const total = performance.now() - t0;
    totals.push(total);
    const places = [...new Set(log.map((x) => x.place))].join("+");
    const bad = max > 0 && total > max;
    if (bad) over++;
    console.log(`run ${r + 1}: unlock → items ready ${Math.round(total)} ms (vaults ${nVaults}, items ${nItems}) · place ${places}${bad ? `  OVER --max ${max}` : ""}`);
    for (const x of log) console.log(`  ${String(Math.round(x.s)).padStart(6)} → ${String(Math.round(x.e)).padStart(6)}  ${x.what}`);
    await c.logout();
  }
  const sorted = [...totals].sort((a, b) => a - b);
  console.log(`median ${Math.round(sorted[Math.floor(sorted.length / 2)])} ms`);
} finally {
  if (registered) {
    try {
      const c = new CapClient(base);
      await c.login(email, master);
      await c.deleteAccount(email, master, email);
      console.log("throwaway account deleted");
    } catch (e) {
      console.log(`LEFT BEHIND ${email}: ${e}`);
      process.exitCode = 1;
    }
  }
}
if (over) {
  console.log(`${over} run(s) over --max ${max} ms`);
  process.exitCode = 1;
}
