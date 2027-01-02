// #3723: audit rows forwarded to a log watch (src/logwatch.ts). What is sent holds no e-mail address, password,
// key or vault content; without LOGWATCH_KEY nothing is fetched; a failed post changes nothing for the audit log.
import { describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { CURSOR_START_SQL, LOGWATCH_BATCH, type AuditRowOut, type WatchStore, forwardAudit, toEvent, watchCfg, watchKind } from "../src/logwatch.ts";

const KEY = "cllw_" + "k".repeat(43);
const URL_ = "https://watch.example/logwatch/v1/events";
const cfg = watchCfg({ LOGWATCH_KEY: KEY, LOGWATCH_URL: URL_ })!;
const NOW = 1_798_600_000_000;
const row = (id: number, kind: string, account_id: string | null = "a1", ip: string | null = "203.0.113.7", at = NOW): AuditRowOut => ({ id, account_id, at, kind, ip });

function memStore(rows: AuditRowOut[], cursor: number | null = 0) {
  const s = { cursor, rows, moves: [] as [number, number][] };
  const store: WatchStore = {
    cursor: async () => s.cursor,
    start: async () => {
      s.cursor = s.rows.reduce((m, r) => Math.max(m, r.id), 0);
    },
    move: async (from, to) => {
      if (s.cursor !== from) return false;
      s.cursor = to;
      s.moves.push([from, to]);
      return true;
    },
    rows: async (after, limit) => s.rows.filter((r) => r.id > after).slice(0, limit),
  };
  return { s, store };
}
function fakeFetch(status = 200) {
  const calls: { url: string; headers: Record<string, string>; body: { events: Record<string, unknown>[] }; raw: string }[] = [];
  const f = (async (url: string, init: RequestInit) => {
    calls.push({ url, headers: init.headers as Record<string, string>, body: JSON.parse(String(init.body)), raw: String(init.body) });
    return new Response("{}", { status });
  }) as unknown as typeof fetch;
  return { calls, f };
}

describe("watchKind", () => {
  it("renames audit kinds to the watch's kinds", () => {
    expect(["login_fail", "login_totp_fail", "login_passkey_fail", "login_limit", "service_login_fail", "admin_auth_fail"].map(watchKind)).toEqual(Array(6).fill("login-fail"));
    expect(["login", "login_enroll_only", "service_login"].map(watchKind)).toEqual(Array(3).fill("login-ok"));
    expect(["totp_remove", "security_key_remove"].map(watchKind)).toEqual(["mfa-off", "mfa-off"]);
    expect(watchKind("vault_member_role")).toBe("role-change");
    expect(watchKind("vault_member_add")).toBe("share-external");
    expect(watchKind("mcp_token_create")).toBe("key-create");
    expect(watchKind("crypto_export")).toBe("data-export");
    expect(["admin_account_delete", "admin_sessions_revoke_all", "scim_delete", "promo_create"].map(watchKind)).toEqual(Array(4).fill("admin-action"));
  });
  it("does not send what the watch has no use for", () => {
    expect(["item_put", "register", "push_on", "session_renew", "admin_api_test", "login_totp", "Bad Kind", ""].map(watchKind)).toEqual(Array(8).fill(null));
  });
});

describe("toEvent", () => {
  it("carries the time, the kind, an opaque actor, the address; the country only for this request's own rows", () => {
    const here = { ip: "203.0.113.7", country: "JP", now: NOW + 500 };
    expect(toEvent(row(1, "login_fail"), here)).toEqual({ at: NOW, kind: "login-fail", actor: "acct:a1", ip: "203.0.113.7", country: "JP", detail: "login_fail" });
    expect(toEvent(row(2, "login", "a1", "198.51.100.1"), here)!.country).toBeUndefined(); // another address
    expect(toEvent(row(3, "login", "a1", "203.0.113.7", NOW - 3_600_000), here)!.country).toBeUndefined(); // an old row
    expect(toEvent(row(4, "login_fail", null), here)!.actor).toBe("ip:203.0.113.7");
    expect(toEvent(row(5, "login_fail", null, null))).toEqual({ at: NOW, kind: "login-fail", actor: "unknown", detail: "login_fail" });
    expect(toEvent(row(6, "item_put"))).toBeNull();
  });
});

describe("forwardAudit", () => {
  it("fetches nothing and reads nothing without LOGWATCH_KEY", async () => {
    expect(watchCfg({})).toBeNull();
    expect(watchCfg({ LOGWATCH_KEY: KEY })).toBeNull(); // no address
    expect(watchCfg({ LOGWATCH_URL: URL_ })).toBeNull(); // no key
    expect(watchCfg({ LOGWATCH_KEY: "short" })).toBeNull();
    expect(watchCfg({ LOGWATCH_KEY: KEY, LOGWATCH_URL: "http://plain.example" })).toBeNull();
    const { calls, f } = fakeFetch();
    let touched = 0;
    const store = new Proxy({} as WatchStore, { get: () => () => (touched++, Promise.resolve(null)) });
    expect(await forwardAudit(store, null, { fetch: f })).toEqual({ sent: 0, skipped: 0, batches: 0 });
    expect(calls.length + touched).toBe(0);
  });

  it("starts at the end of the log on the first run (old rows are not sent)", async () => {
    const { s, store } = memStore([row(1, "login_fail"), row(2, "login")], null);
    const { calls, f } = fakeFetch();
    await forwardAudit(store, cfg, { fetch: f });
    expect(s.cursor).toBe(2);
    expect(calls).toHaveLength(0);
  });

  it("posts batches of at most 100 with the key, and the body holds no e-mail, password, key or vault content", async () => {
    const rows = Array.from({ length: 230 }, (_, i) => row(i + 1, i % 2 ? "login_fail" : "item_put", `acct-${i % 7}`));
    const { s, store } = memStore(rows);
    const { calls, f } = fakeFetch();
    const r = await forwardAudit(store, cfg, { fetch: f, here: { ip: "203.0.113.7", country: "JP", now: NOW } });
    expect(r).toEqual({ sent: 115, skipped: 115, batches: 3 });
    expect(s.cursor).toBe(230);
    expect(calls.map((c) => c.body.events.length)).toEqual([50, 50, 15]);
    expect(Math.max(...calls.map((c) => c.body.events.length))).toBeLessThanOrEqual(LOGWATCH_BATCH);
    for (const c of calls) {
      expect(c.url).toBe(URL_);
      expect(c.headers.authorization).toBe(`Bearer ${KEY}`);
      expect(c.raw).not.toContain(KEY); // the key travels in the header only
      expect(c.raw).not.toMatch(/@|password|passphrase|secret|token|cipher|vault_key|wrapped|totp_secret/i);
      for (const e of c.body.events) expect(Object.keys(e).sort()).toEqual(["actor", "at", "country", "detail", "ip", "kind"]);
    }
  });

  it("puts the cursor back when the post fails, and never throws", async () => {
    const { s, store } = memStore([row(1, "login_fail"), row(2, "login_fail")]);
    const bad = fakeFetch(500);
    expect(await forwardAudit(store, cfg, { fetch: bad.f })).toMatchObject({ sent: 0, failed: "status 500" });
    expect(s.cursor).toBe(0);
    const down = (async () => {
      throw new Error("network down");
    }) as unknown as typeof fetch;
    expect(await forwardAudit(store, cfg, { fetch: down })).toMatchObject({ sent: 0, failed: "network down" });
    expect(s.cursor).toBe(0);
    const broken = new Proxy({} as WatchStore, { get: () => () => Promise.reject(new Error("no such table: logwatch_cursor")) });
    expect(await forwardAudit(broken, cfg, { fetch: bad.f })).toMatchObject({ sent: 0, failed: "no such table: logwatch_cursor" });
    const ok = fakeFetch();
    expect(await forwardAudit(store, cfg, { fetch: ok.f })).toMatchObject({ sent: 2, batches: 1 }); // the same rows, next run
    expect(s.cursor).toBe(2);
  });

  it("does not send the same rows twice when two runs meet, and keeps going past the watch's daily limit (429)", async () => {
    const { s, store } = memStore([row(1, "login_fail"), row(2, "login")]);
    const a = fakeFetch(), b = fakeFetch(429);
    const [ra, rb] = await Promise.all([forwardAudit(store, cfg, { fetch: a.f }), forwardAudit(store, cfg, { fetch: a.f })]);
    expect(ra.sent + rb.sent).toBe(2);
    expect(a.calls).toHaveLength(1);
    s.rows.push(row(3, "login_fail"));
    expect(await forwardAudit(store, cfg, { fetch: b.f })).toMatchObject({ sent: 1 });
    expect(s.cursor).toBe(3);
  });
});

// #5308: the unit store above never ran the statement; in production it did not parse and nothing was sent
describe("the cursor's first row (the SQL d1Store runs)", () => {
  it("parses in SQLite, starts at the end of the log, and leaves a cursor that is there alone", () => {
    const db = new DatabaseSync(":memory:");
    db.exec("CREATE TABLE audit (id INTEGER PRIMARY KEY, at INTEGER); CREATE TABLE logwatch_cursor (id INTEGER PRIMARY KEY CHECK (id = 1), last_id INTEGER NOT NULL, at INTEGER NOT NULL);");
    db.exec("INSERT INTO audit (id, at) VALUES (7, 1), (9, 2)");
    db.prepare(CURSOR_START_SQL).run(123);
    expect({ ...db.prepare("SELECT last_id, at FROM logwatch_cursor WHERE id = 1").get() }).toEqual({ last_id: 9, at: 123 });
    db.exec("INSERT INTO audit (id, at) VALUES (12, 3)");
    db.prepare(CURSOR_START_SQL).run(456);
    expect({ ...db.prepare("SELECT last_id, at FROM logwatch_cursor WHERE id = 1").get() }).toEqual({ last_id: 9, at: 123 });
  });
});
