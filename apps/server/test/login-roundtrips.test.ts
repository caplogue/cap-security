// #3351: POST /api/login makes at most 5 round trips to D1 (it made about 14, one after the other), and
// leaves the same rows behind: the audit log, the failure counts, the device list, the sessions.
// The Worker runs in-process on node:sqlite (test/sqlite-d1.ts), so each call to the database can be counted.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CapClient } from "@cap/core";
import { POLICY } from "../src/config.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";

const pw = "round trips test master password, long enough";
/** #3358: the limit lives in docs/speed-budget.json only (CAP_SPEED_BUDGET: another file, to see the test fail) */
const LOGIN_D1 = (JSON.parse(readFileSync(process.env.CAP_SPEED_BUDGET ?? new URL("../../../docs/speed-budget.json", import.meta.url), "utf8")) as { roundtrips: { login_d1: number } }).roundtrips.login_d1;
const w = inProcess();
const { store, device, trips } = w;
// #3353: the client asks the sign-in to carry the vault list and first pages (`include`, src/first.ts): those
// reads are counted on their own below; the rest of this file counts the sign-in itself, as #3351 set it
let withInclude = false;
w.hook.extra = (path) => (path === "/api/login" && !withInclude ? { include: undefined } : null);
beforeAll(() => w.install());
afterAll(() => w.restore());

const lastTrips = (path: string) => trips[path]![trips[path]!.length - 1]!;
/** the audit rows of the sign-in itself (what the client does after it, like reading its keys, is left out) */
const auditOf = (id: string) =>
  store
    .rows<{ kind: string }>("SELECT kind FROM audit WHERE account_id = ? ORDER BY rowid", id)
    .map((r) => r.kind)
    .filter((k) => /^(login|session_limit|notice)/.test(k));
const limits = () =>
  store
    .rows<{ key: string; failures: number }>("SELECT key, failures FROM login_limit WHERE key LIKE 'e:%' OR key LIKE 'ew:%' OR key LIKE 'ip:%' ORDER BY key")
    .map((r) => `${r.key.replace(/[0-9a-f]{64}/, "<email>")}=${r.failures}`);
const count = (table: string, id: string) => store.rows<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table} WHERE account_id = ?`, id)[0]!.n;
async function login(email: string, password = pw) {
  const c = new CapClient(ORIGIN);
  await c.login(email, password);
  return c;
}
const refused = async (p: Promise<unknown>) => p.then(() => 0, (e: { status?: number }) => e.status ?? -1);

describe("POST /api/login: round trips to D1 (#3351)", () => {
  const email = `trips-${Date.now()}@example.test`;
  let id = "";

  it("a sign-in makes at most 5 round trips, and leaves one audit row, one session, one device", async () => {
    device.ip = "10.90.0.1";
    const c = new CapClient(ORIGIN);
    await c.register(email, pw);
    id = store.rows<{ id: string }>("SELECT id FROM account WHERE email = ?", email)[0]!.id;
    store.rows("DELETE FROM audit WHERE account_id = ?", id);
    await login(email);
    expect(lastTrips("/api/login")).toBeLessThanOrEqual(LOGIN_D1);
    expect(lastTrips("/api/login")).toBe(4);
    expect(auditOf(id)).toEqual(["login"]);
    expect(count("session", id)).toBe(1);
    expect(count("device_seen", id)).toBe(1);
    // the try was taken back off every count, and the per-address count of this email is gone
    expect(limits()).toEqual(["e:<email>=0", "ip:10.90.0.1=0"]);
  });

  it("a wrong password: 401, counted under every key, one login_fail row, no session", async () => {
    device.ip = "10.90.0.2";
    const sessions = count("session", id);
    expect(await refused(login(email, pw + "x"))).toBe(401);
    expect(auditOf(id).slice(-1)).toEqual(["login_fail"]);
    expect(count("session", id)).toBe(sessions);
    expect(limits()).toEqual(["e:<email>=1", "e:<email>|10.90.0.2=1", "ip:10.90.0.1=0", "ip:10.90.0.2=1"]);
    // then the right one from the same address: its own try comes back off, the failure before it stays
    // under the email and the address, and the email-and-address count is forgotten
    await login(email);
    expect(lastTrips("/api/login")).toBe(4);
    expect(limits()).toEqual(["e:<email>=1", "ip:10.90.0.1=0", "ip:10.90.0.2=1"]);
    expect(auditOf(id).slice(-2)).toEqual(["login_fail", "login"]);
  });

  it("an unknown email is answered like a wrong password", async () => {
    device.ip = "10.90.0.3";
    expect(await refused(login(`nobody-${Date.now()}@example.test`))).toBe(401);
    expect(store.rows<{ kind: string }>("SELECT kind FROM audit WHERE account_id IS NULL ORDER BY rowid DESC LIMIT 1")[0]!.kind).toBe("login_fail");
  });

  it("a new device: the device is written down and the owner is told (here: no mail set up, so notice_fail)", async () => {
    device.ip = "10.90.0.4";
    device.ua = "round-trips-test/another-device";
    const before = auditOf(id).length;
    await login(email);
    const added = auditOf(id).slice(before);
    expect(added[0]).toBe("login");
    expect(added.length).toBeLessThanOrEqual(2);
    expect(count("device_seen", id)).toBe(3);
    device.ua = "in-process-test/1";
  });

  it("past the session limit the one used least recently ends, with its audit row", async () => {
    device.ip = "10.90.0.1";
    for (let n = count("session", id); n < POLICY.maxSessions; n++) await login(email);
    expect(count("session", id)).toBe(POLICY.maxSessions);
    const before = auditOf(id).length;
    await login(email);
    expect(count("session", id)).toBe(POLICY.maxSessions);
    expect(auditOf(id).slice(before)).toEqual(["login", "session_limit_end"]);
  });

  it("if the last batch fails nothing of it is written and the sign-in goes on statement by statement", async () => {
    device.ip = "10.90.0.1";
    const sessions = count("session", id);
    const before = auditOf(id).length;
    store.count.failBatch = /INSERT INTO session/;
    try {
      await login(email);
    } finally {
      store.count.failBatch = null;
    }
    expect(auditOf(id).slice(before)).toEqual(["login", "session_limit_end"]);
    expect(count("session", id)).toBe(sessions);
    expect(limits().find((x) => x.startsWith("ip:10.90.0.1"))).toBe("ip:10.90.0.1=0");
  });
  it("too many wrong passwords: 429 before anything is checked, with no sign-in audit row", async () => {
    device.ip = "10.90.0.9";
    // the 10th failure of this email (one was counted above) sets its first wait
    for (let i = 0; i < 9; i++) expect(await refused(login(email, pw + i))).toBe(401);
    const before = auditOf(id).length;
    // the right password now: refused all the same, and not even looked at
    expect(await refused(login(email))).toBe(429);
    // one read of the counts (nothing else of the sign-in runs); the other two are the server's note of a
    // refused request (http.ts auditCounted: a count, and a row for the 1st, 10th, 100th…)
    expect(lastTrips("/api/login")).toBe(3);
    expect(auditOf(id).length).toBe(before);
    expect(limits()).toContain("e:<email>|10.90.0.9=9");
    expect(limits()).toContain("e:<email>=10");
    expect(limits()).toContain("ew:<email>=60");
  });

  it("with the client's `include` (#3353) the reads of `first` come on top, and a wrong password reads nothing more", async () => {
    device.ip = "10.90.0.10";
    const fresh = `trips-include-${Date.now()}@example.test`;
    await new CapClient(ORIGIN).register(fresh, pw);
    withInclude = true;
    try {
      const c = await login(fresh);
      // the sign-in's 4, then what GET /api/vaults, /api/account and /api/sync (one vault) read
      expect(lastTrips("/api/login")).toBeGreaterThan(4);
      expect(lastTrips("/api/login")).toBeLessThanOrEqual(10);
      expect(c.vaults()).toHaveLength(1);
      expect(await refused(login(fresh, pw + "x"))).toBe(401);
      expect(lastTrips("/api/login")).toBeLessThanOrEqual(4);
    } finally {
      withInclude = false;
    }
  });
});
