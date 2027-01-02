// #5601: a 401 for a token that was a session until lately (signed out, ended by the admin, expired) is counted
// into refused_hour under "<route>#ended"; a token that never was a session stays on the route itself. The caller
// gets the same answer either way, and session_ended names no account.
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { CapClient, DEFAULT_KDF } from "@cap/core";
import { ENDED_SUFFIX, hourOf } from "../src/http.ts";
import { spreadIps } from "./ip.ts";

spreadIps();

const url = inject("inviteUrl");
const adminToken = inject("adminToken");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("invitePersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const count = (route: string) =>
  sql<{ n: number }>(`SELECT COALESCE(SUM(n), 0) AS n FROM refused_hour WHERE status = 401 AND route = '${route}' AND hour >= ${hourOf(Date.now()) - 1}`)[0]!.n;
const ask = (path: string, token: string) => fetch(url + path, { headers: { authorization: `Bearer ${token}` } });

const pw = "session ended test master password, long enough";
async function account(tag: string) {
  const inv = await fetch(`${url}/api/admin/invites`, { method: "POST", headers: { authorization: `Bearer ${adminToken}` } });
  expect(inv.status).toBe(201);
  const { code } = (await inv.json()) as { code: string };
  const email = `ended-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(url);
  await c.register(email, pw, DEFAULT_KDF, code);
  await c.login(email, pw);
  return { c, email };
}

describe("refused_hour: a session that has ended", () => {
  it("signed out, then asked again: counted on the route + #ended; a made-up token on the route; the answers are the same", async () => {
    const route = "/api/approvals";
    const { c } = await account("out");
    const token = c.token!;
    expect((await ask(route, token)).status).toBe(200);
    await c.logout();
    const ended = count(route + ENDED_SUFFIX);
    const plain = count(route);

    const a = await ask(route, token);
    const b = await ask(route, token);
    const made = await ask(route, randomBytes(32).toString("base64url"));
    expect([a.status, b.status, made.status]).toEqual([401, 401, 401]);
    expect(await a.text()).toBe(await made.text());
    expect(count(route + ENDED_SUFFIX)).toBe(ended + 2);
    expect(count(route)).toBe(plain + 1);
    expect(ENDED_SUFFIX).toBe("#ended");
  });

  it("ended by the admin (another place that deletes sessions): the same; the kept row names no account", async () => {
    const route = "/api/sync";
    const { c } = await account("admin");
    const token = c.token!;
    const r = await fetch(`${url}/api/admin/accounts/${c.accountId}/sessions`, { method: "DELETE", headers: { authorization: `Bearer ${adminToken}` } });
    expect(r.status).toBe(200);
    const ended = count(route + ENDED_SUFFIX);
    expect((await ask(`${route}?since=0`, token)).status).toBe(401);
    expect(count(route + ENDED_SUFFIX)).toBe(ended + 1);
    const rows = sql<Record<string, unknown>>("SELECT * FROM session_ended LIMIT 5");
    expect(rows.length).toBeGreaterThan(0);
    expect(Object.keys(rows[0]!).sort()).toEqual(["ended_at", "token_hash"]);
  });
});
