// The audit log as a keyed chain (src/auditchain.ts): rows are sealed, a changed or removed row is
// named by GET /api/admin/audit/verify, the daily cron deletes old rows from the start of the log
// (verification then starts from the anchor) and erases old addresses. Without AUDIT_KEY the log
// behaves as before (the open server and the gate server here have no key).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient } from "@cap/core";

spreadIps();
const inviteUrl = inject("inviteUrl");
const adminToken = inject("adminToken");
const DAY = 24 * 60 * 60 * 1000;

function sqlAt<T>(persist: string, query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[]).at(-1)!.results;
}
const sql = <T>(q: string) => sqlAt<T>(inject("invitePersist"), q);

type Verify = { ok: boolean; checked: number; broken: { id: number; why: string }[]; unsealed: number; from: number; last: { id: number } | null };
const verify = async (url = inviteUrl): Promise<{ status: number; body: Verify }> => {
  const r = await fetch(`${url}/api/admin/audit/verify`, { headers: { authorization: `Bearer ${adminToken}` } });
  return { status: r.status, body: (await r.json()) as Verify };
};
const cron = (url: string) => fetch(`${url}/__scheduled?cron=0+18+*+*+*`);
const until = async (ok: () => boolean) => {
  for (let i = 0; i < 40 && !ok(); i++) await new Promise((r) => setTimeout(r, 250));
  return ok();
};

describe("the audit chain (AUDIT_KEY set)", () => {
  const now = Date.now();
  let ids: { old1: number; old2: number; mid: number; recent: number };

  it("deletes rows past AUDIT_RETENTION_DAYS from the start, erases addresses past AUDIT_IP_DAYS, and verifies from the anchor", async () => {
    // a fresh log for this test: the rows other files wrote are dropped and the chain starts after them
    sql("DELETE FROM audit; UPDATE audit_anchor SET last_id = COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'audit'), 0), mac = '' WHERE id = 1");
    // written straight to the table, as emailcheck.ts and account.ts do: the cron seals them
    sql(
      `INSERT INTO audit (account_id, at, kind, ip) VALUES ('acct-old', ${now - 400 * DAY}, 'login', '198.51.100.1'), ` +
        `('acct-old', ${now - 399 * DAY}, 'item_put', '198.51.100.1'), ('acct-mid', ${now - 100 * DAY}, 'login', '198.51.100.7'), ` +
        `('acct-new', ${now - 1000}, 'login', '198.51.100.9')`,
    );
    const rows = sql<{ id: number }>("SELECT id FROM audit ORDER BY id");
    expect(rows).toHaveLength(4);
    ids = { old1: rows[0]!.id, old2: rows[1]!.id, mid: rows[2]!.id, recent: rows[3]!.id };

    expect((await cron(inviteUrl)).ok).toBe(true);
    expect(await until(() => sql("SELECT id FROM audit").length === 2)).toBe(true);
    const left = sql<{ id: number; ip: string | null; mac: string | null; prev_mac: string | null }>("SELECT id, ip, mac, prev_mac FROM audit ORDER BY id");
    expect(left.map((r) => r.id)).toEqual([ids.mid, ids.recent]);
    expect(left[0]!.ip).toBeNull(); // past 90 days: erased
    expect(left[1]!.ip).toBe("198.51.100.9");
    expect(left.every((r) => /^[0-9a-f]{64}$/.test(r.mac ?? ""))).toBe(true);
    // the anchor is the last deleted row, and the first row left chains to it
    const anchor = sql<{ last_id: number; mac: string }>("SELECT last_id, mac FROM audit_anchor")[0]!;
    expect(anchor.last_id).toBe(ids.old2);
    expect(left[0]!.prev_mac).toBe(anchor.mac);

    const v = await verify();
    expect(v.status).toBe(200);
    expect(v.body).toMatchObject({ ok: true, checked: 2, broken: [], unsealed: 0, from: ids.old2, last: { id: ids.recent } });
  });

  it("seals rows written by the routes", async () => {
    // a wrong admin token is audited (admin_auth_fail) through audit() in http.ts
    const bad = await fetch(`${inviteUrl}/api/admin/audit/verify`, { headers: { authorization: "Bearer not-the-token" } });
    expect(bad.status).toBe(401);
    expect(await until(() => sql("SELECT id FROM audit WHERE kind = 'admin_auth_fail' AND mac IS NOT NULL").length === 1)).toBe(true);
    const v = await verify();
    expect(v.body).toMatchObject({ ok: true, checked: 3, unsealed: 0 });
  });

  it("names the row that was changed, and the row after one that was removed", async () => {
    const row = sql<{ id: number; kind: string; account_id: string; ip: string }>(`SELECT id, kind, account_id, ip FROM audit WHERE id = ${ids.recent}`)[0]!;

    sql(`UPDATE audit SET kind = 'logout' WHERE id = ${ids.recent}`);
    let v = await verify();
    expect(v.body.ok).toBe(false);
    expect(v.body.broken[0]).toEqual({ id: ids.recent, why: "row changed" });
    sql(`UPDATE audit SET kind = '${row.kind}' WHERE id = ${ids.recent}`);

    sql(`UPDATE audit SET account_id = 'someone-else' WHERE id = ${ids.recent}`);
    v = await verify();
    expect(v.body.broken[0]).toEqual({ id: ids.recent, why: "account changed" });
    sql(`UPDATE audit SET account_id = '${row.account_id}' WHERE id = ${ids.recent}`);

    sql(`UPDATE audit SET at = at + 1 WHERE id = ${ids.mid}`);
    v = await verify();
    expect(v.body.broken[0]).toEqual({ id: ids.mid, why: "row changed" });
    sql(`UPDATE audit SET at = at - 1 WHERE id = ${ids.mid}`);

    // erasing the account and the address (account deletion, retention) does not break the chain
    sql(`UPDATE audit SET account_id = NULL, ip = NULL WHERE id = ${ids.recent}`);
    expect((await verify()).body.ok).toBe(true);

    // removing a row: the next one no longer chains
    const saved = sql<Record<string, string | number | null>>(`SELECT * FROM audit WHERE id = ${ids.mid}`)[0]!;
    sql(`DELETE FROM audit WHERE id = ${ids.mid}`);
    v = await verify();
    expect(v.body.ok).toBe(false);
    expect(v.body.broken[0]!.id).toBeGreaterThan(ids.mid);
    expect(v.body.broken[0]!.why).toBe("a row before it was removed or changed");
    const cols = Object.keys(saved);
    const val = (x: string | number | null) => (x === null ? "NULL" : typeof x === "number" ? String(x) : `'${x}'`);
    sql(`INSERT INTO audit (${cols.join(", ")}) VALUES (${cols.map((k) => val(saved[k]!)).join(", ")})`);
    expect((await verify()).body.ok).toBe(true);
  });

  it("answers only the admin", async () => {
    expect((await fetch(`${inviteUrl}/api/admin/audit/verify`)).status).toBe(401);
  });
});

describe("without AUDIT_KEY (self-hosted)", () => {
  it("writes the log as before: no macs, no retention, no verify", async () => {
    const baseUrl = inject("baseUrl");
    const persist = inject("persist");
    const old = Date.now() - 2000 * DAY;
    sqlAt(persist, `INSERT INTO audit (account_id, at, kind, ip) VALUES (NULL, ${old}, 'selfhost_old', '198.51.100.3')`);
    const c = new CapClient(baseUrl);
    const email = `auditchain-${Date.now()}@example.test`;
    await c.register(email, "audit chain test password, long enough");
    await c.login(email, "audit chain test password, long enough");
    expect((await cron(baseUrl)).ok).toBe(true);
    await new Promise((r) => setTimeout(r, 1500));
    const rows = sqlAt<{ kind: string; ip: string | null; mac: string | null }>(persist, `SELECT kind, ip, mac FROM audit WHERE kind = 'selfhost_old' OR account_id = '${c.accountId}'`);
    expect(rows.length).toBeGreaterThan(1);
    expect(rows.every((r) => r.mac === null)).toBe(true);
    expect(rows.find((r) => r.kind === "selfhost_old")?.ip).toBe("198.51.100.3");
    // the gate server has an admin token but no AUDIT_KEY
    const r = await fetch(`${inject("gateUrl")}/api/admin/audit/verify`, { headers: { authorization: `Bearer ${adminToken}` } });
    expect(r.status).toBe(404);
  });
});
