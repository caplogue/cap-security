// #1872: the WordPress plugin's paid key on a real instance (dev): issue → activate → status → deactivate → status 401,
// a staging host is let in but not counted. The account is a throwaway (@example.test) made with an operator invite
// and deleted at the end, which also deletes its wp_license and wp_site rows.
//
//   BASE=https://cap-security-dev.example ADMIN_TOKEN=... node apps/web/test/prod-wp-license.mjs
// The key is issued with PRO_TOKEN when set (an ADMIN_TOKENS key with the "pro" scope; a test- key that has only
// invites and accounts gets 403 there, #4136); without it, with ADMIN_TOKEN.
// With ADMIN_TWO_PERSON=1 on the server (#1639), give a test- ADMIN_TOKENS key: only it deletes the test accounts (made in the last 24 hours) without a second approval.
// #3369 / #4126: this run's own refusals (the 401s and 403s it asks for on purpose) are not counted into the
// operator's refusal_spike alert: selftest.mjs marks every request to BASE (the server checks the mark against a test- key)
import "./selftest.mjs";
import { createRequire } from "node:module";
createRequire(import.meta.url);
const { CapClient } = await import("@cap/core");

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const admin = process.env.ADMIN_TOKEN ?? "";
const proToken = process.env.PRO_TOKEN || admin;
if (!base || !admin) throw new Error("set BASE and ADMIN_TOKEN");
let failures = 0;
const ok = (c, m) => { console.log(`${c ? "PASS" : "FAIL"}  ${m}`); if (!c) failures++; };
const call = (method, path, { body, bearer } = {}) =>
  fetch(base + path, { method, headers: { ...(bearer ? { authorization: `Bearer ${bearer}` } : {}), ...(body ? { "content-type": "application/json" } : {}) }, body: body ? JSON.stringify(body) : undefined });
const read = async (r) => { const t = await r.text(); try { return JSON.parse(t); } catch { return t; } };

let accountId = null;
try {
  const inv = await call("POST", "/api/admin/invites", { bearer: admin, body: { ttl_seconds: 3600, note: "prod-wp-license #1872 (deleted with its account)" } });
  if (inv.status !== 201) throw new Error(`invite ${inv.status}`);
  const email = `prodwp-${Date.now()}@example.test`;
  const c = new CapClient(base);
  accountId = (await c.register(email, `prod wp license ${crypto.randomUUID()} ${Date.now()}`, undefined, (await inv.json()).code)).accountId;

  const lic = await call("POST", "/api/admin/wp-licenses", { bearer: proToken, body: { account_id: accountId, interval: "month" } });
  const licBody = await read(lic);
  ok(lic.status === 201 && typeof licBody.key === "string", `issue a key: ${lic.status}`);
  const key = licBody.key;

  const act = await call("POST", "/api/wp/activate", { body: { key, url: "https://wp-check.example.com" } });
  const actBody = await read(act);
  ok(act.status === 201 && typeof actBody.site_token === "string", `activate wp-check.example.com: ${act.status} counted=${actBody.counted}`);
  const token = actBody.site_token;

  const st = await call("GET", "/api/wp/status", { bearer: token });
  const stBody = await read(st);
  ok(st.status === 200 && stBody.reason === "unverified", `status: ${st.status} reason=${stBody.reason}`);

  const stg = await call("POST", "/api/wp/activate", { body: { key, url: "https://staging.wp-check.example.com" } });
  const stgBody = await read(stg);
  ok(stg.status === 201 && stgBody.counted === false, `staging.wp-check.example.com: ${stg.status} counted=${stgBody.counted}`);

  const de = await call("POST", "/api/wp/deactivate", { bearer: token });
  ok(de.status === 200, `deactivate: ${de.status}`);
  const st2 = await call("GET", "/api/wp/status", { bearer: token });
  ok(st2.status === 401, `status after deactivate: ${st2.status}`);
  if (stgBody.site_token) await call("POST", "/api/wp/deactivate", { bearer: stgBody.site_token });
} catch (e) {
  ok(false, `stopped: ${String(e?.stack ?? e).split("\n").slice(0, 3).join(" | ")}`);
} finally {
  if (accountId) {
    const r = await call("DELETE", `/api/admin/accounts/${encodeURIComponent(accountId)}`, { bearer: admin });
    ok(r.status === 200, `throwaway account deleted (${r.status})`);
    console.log(`account ${accountId}`);
  }
}
console.log(failures ? `${failures} FAILED` : "ALL PASSED");
process.exit(failures ? 1 : 0);
