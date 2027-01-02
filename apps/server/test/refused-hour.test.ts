// #3369 (点検 E-4): every 401 and 403 is counted per hour, status and route into refused_hour (a number only, no
// address); a request with the run-throughs' mark of a live test- key (x-cap-selftest) is not counted.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { hourOf } from "../src/http.ts";

const url = inject("twoUrl");
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const mark = (token: string) => sha(`cap-selftest:${sha(token)}`);

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("twoPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const count = (status: number, route: string) =>
  sql<{ n: number }>(`SELECT COALESCE(SUM(n), 0) AS n FROM refused_hour WHERE status = ${status} AND route = '${route}' AND hour >= ${hourOf(Date.now()) - 1}`)[0]!.n;

describe("refused_hour", () => {
  it("counts 401s per route without the address; the test- key's mark keeps a request out; a wrong mark does not", async () => {
    const [alice, , smoke] = inject("twoTokens");
    const route = "/api/sync";
    const before = count(401, route);
    const get = (h: Record<string, string> = {}) => fetch(`${url}${route}?since=0`, { headers: { "cf-connecting-ip": "203.0.113.77", ...h } });
    for (let i = 0; i < 3; i++) expect((await get()).status).toBe(401);
    expect(count(401, route)).toBe(before + 3);
    // the run-throughs' mark (test-smoke): not counted
    for (let i = 0; i < 2; i++) expect((await get({ "x-cap-selftest": mark(smoke!) })).status).toBe(401);
    expect(count(401, route)).toBe(before + 3);
    // a mark of a key that is not a test- key, or nonsense: counted
    expect((await get({ "x-cap-selftest": mark(alice!) })).status).toBe(401);
    expect((await get({ "x-cap-selftest": "0".repeat(64) })).status).toBe(401);
    expect(count(401, route)).toBe(before + 5);
    // nothing in the table names a caller
    const rows = sql<Record<string, unknown>>("SELECT * FROM refused_hour");
    expect(JSON.stringify(rows)).not.toContain("203.0.113.77");
    expect(Object.keys(rows[0]!).sort()).toEqual(["hour", "n", "route", "status"]);
  });

  it("#5489: a 401 of /mcp with no key is counted on /mcp#nokey, one with a wrong key on /mcp", async () => {
    const post = (h: Record<string, string> = {}) =>
      fetch(`${url}/mcp`, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.79", ...h }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}' });
    const keyless = count(401, "/mcp#nokey");
    const wrong = count(401, "/mcp");
    for (let i = 0; i < 2; i++) expect((await post()).status).toBe(401);
    expect((await post({ authorization: `Bearer cap_mcp_${"x".repeat(43)}` })).status).toBe(401);
    expect(count(401, "/mcp#nokey")).toBe(keyless + 2);
    expect(count(401, "/mcp")).toBe(wrong + 1);
  });

  it("a 403 of the admin API is counted too (the route wrote its own audit row)", async () => {
    const [, , , desk] = inject("twoTokens");
    const route = "/api/admin/audit/verify";
    const before = count(403, route);
    const r = await fetch(`${url}${route}`, { headers: { authorization: `Bearer ${desk}`, "cf-connecting-ip": "203.0.113.78" } });
    expect(r.status).toBe(403);
    expect(count(403, route)).toBe(before + 1);
  });
});
