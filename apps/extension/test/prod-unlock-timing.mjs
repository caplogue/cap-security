// How long the extension's unlock takes against the real instance (#2466, follow-up of #2462).
//
//   BASE=https://vault.example.com ADMIN_TOKEN=<invites scope> node apps/extension/test/prod-unlock-timing.mjs [--items N] [--runs N]
//
// The extension's background (background.ts openVault) does client.login() then sync(): the same
// @cap/core calls run here in Node, on a throwaway account (@example.test, password only, no device key),
// timing each request and the key derivation (prelogin answer → login request). Deletes the account at the end.
import { CapClient, newId } from "@cap/core";

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? Number(process.argv[i + 1]) : d; };
const nItems = arg("--items", 1), runs = arg("--runs", 3);

let t0 = 0;
let log = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === "string" ? input : input.url);
  const s = performance.now() - t0;
  const r = await realFetch(input, init);
  log.push({ s, e: performance.now() - t0, what: `${init?.method ?? "GET"} ${url.pathname}` });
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
const master = `timing ${Math.random().toString(36).slice(2)} ${Date.now()}`;
const setup = new CapClient(base);
let registered = false;
const totals = [];
try {
  await setup.register(email, master, undefined, invite);
  registered = true;
  await setup.login(email, master);
  await setup.sync();
  for (let i = 0; i < Math.max(1, nItems); i++) await setup.putItem(newId(), 0, { title: `Timing item ${String(i).padStart(4, "0")}`, username: `user${i}@example.org`, url: `https://site${i}.example.org/login` });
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
    console.log(`run ${r + 1}: unlock → items ready ${Math.round(total)} ms (items ${nItems})`);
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
