// ASVS V16.3.1–V16.3.3 (#1499): sign-in through MCP tokens, reads of vault contents and refused requests are in the
// audit log; floods are counted (rows at the 1st, 10th, 100th, …) instead of one row each.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { CapClient } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { isCountMark, routeShape } from "../src/http.ts";

const baseUrl = inject("baseUrl");
const pw = "security events test master password, long enough";
spreadIps();

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const rows = (where: string) => sql<{ kind: string; account_id: string | null; ip: string }>(`SELECT kind, account_id, ip FROM audit WHERE ${where} ORDER BY id`);
const ip = () => `10.77.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;

async function account(tag: string) {
  const email = `secev-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, token: c.exportSession()!.token };
}

describe("security events in the audit log", () => {
  it("counts: rows at 1, 10, 100, …; ids folded in the route", () => {
    expect([1, 2, 9, 10, 11, 99, 100, 1000, 1001, 10000].filter(isCountMark)).toEqual([1, 10, 100, 1000, 10000]);
    expect(routeShape("/api/items/AbCdEfGhIjKlMnOpQr/history")).toBe("/api/items/:id/history");
  });

  it("V16.3.1: a failed and an expired MCP token sign-in are rows; a good one is counted", async () => {
    const addr = ip();
    const bad = await fetch(`${baseUrl}/mcp`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": addr, authorization: `Bearer cap_mcp_${"x".repeat(43)}` }, body: "{}" });
    expect(bad.status).toBe(401);
    expect(rows(`ip = '${addr}'`).map((r) => r.kind)).toEqual(["mcp_auth_fail"]);
    const { c, email } = await account("mcp");
    const { id, token } = await c.createMcpToken("agent", email, pw, { days: 1 });
    const ping = () =>
      fetch(`${baseUrl}/mcp`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": addr, authorization: `Bearer ${token}` }, body: '{"jsonrpc":"2.0","id":1,"method":"ping"}' });
    for (let i = 0; i < 3; i++) expect((await ping()).status).toBe(200);
    expect(rows(`account_id = '${c.accountId}' AND kind = 'mcp_auth'`)).toHaveLength(1);
    sql(`UPDATE mcp_token SET expires_at = ${Date.now() - 1000} WHERE id = '${id}'`);
    expect((await ping()).status).toBe(401);
    expect(rows(`account_id = '${c.accountId}' AND kind = 'mcp_auth_expired'`)).toHaveLength(1);
  });

  it("V16.3.2: reading the vault is a row (without the contents), once per window", async () => {
    const addr = ip();
    const { c, token } = await account("read");
    const get = () => fetch(`${baseUrl}/api/sync?since=0`, { headers: { authorization: `Bearer ${token}`, "cf-connecting-ip": addr } });
    expect((await get()).status).toBe(200);
    expect((await get()).status).toBe(200);
    expect(rows(`account_id = '${c.accountId}' AND kind = 'data_read'`)).toHaveLength(1);
  });

  it("V16.3.3: refused input, a missing session and a rate limit are rows; ten of a kind make a second row", async () => {
    const addr = ip();
    const { c, token } = await account("refuse");
    const h = { authorization: `Bearer ${token}`, "cf-connecting-ip": addr };
    expect((await fetch(`${baseUrl}/api/sync?since=x`, { headers: h })).status).toBe(400);
    expect(rows(`account_id = '${c.accountId}' AND kind = 'input_rejected'`)).toHaveLength(1);
    for (let i = 0; i < 9; i++) await fetch(`${baseUrl}/api/sync?since=x`, { headers: h });
    expect(rows(`account_id = '${c.accountId}' AND kind = 'input_rejected'`)).toHaveLength(2);
    const anon = ip();
    expect((await fetch(`${baseUrl}/api/sync?since=0`, { headers: { "cf-connecting-ip": anon } })).status).toBe(401);
    expect(rows(`ip = '${anon}'`).map((r) => r.kind)).toEqual(["auth_rejected"]);
    // prelogin is limited per address: past the limit the 429 is a row
    const flood = ip();
    let limited = 0;
    for (let i = 0; i < 200 && !limited; i++) {
      const r = await fetch(`${baseUrl}/api/prelogin`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": flood }, body: JSON.stringify({ email: `x${i}@example.test` }) });
      if (r.status === 429) limited = i;
    }
    expect(limited).toBeGreaterThan(0);
    expect(rows(`ip = '${flood}' AND kind = 'rate_limited'`)).toHaveLength(1);
  });
});
