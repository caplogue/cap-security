// #3355: the request's log line says where it ran and how many D1 round trips it made, and nothing else new.
import { describe, expect, it } from "vitest";
import { countD1, requestLogLine } from "../src/d1count.ts";

/** A stand-in for D1: statements remember their query and binds; batch() checks it gets the real statements. */
function fakeD1() {
  const made = new Set<object>();
  const stmt = (q: string, binds: unknown[] = []): D1PreparedStatement => {
    const s = {
      q,
      binds,
      bind: (...a: unknown[]) => stmt(q, a),
      run: async () => ({ success: true, meta: { changes: 1 }, results: [] }),
      all: async () => ({ success: true, meta: {}, results: [{ q, binds }] }),
      first: async () => ({ q, binds }),
      raw: async () => [[q]],
    };
    made.add(s);
    return s as unknown as D1PreparedStatement;
  };
  const db = {
    prepare: (q: string) => stmt(q),
    batch: async (sts: D1PreparedStatement[]) => {
      if (!sts.every((s) => made.has(s))) throw new Error("not a D1 statement");
      return sts.map(() => ({ success: true, meta: {}, results: [] }));
    },
    exec: async () => ({ count: 1, duration: 0 }),
    dump: async () => new ArrayBuffer(0),
  };
  return db as unknown as D1Database;
}

describe("countD1 (#3355)", () => {
  it("counts each round trip and leaves the answers as they are", async () => {
    const { db, counter } = countD1(fakeD1());
    expect(await db.prepare("SELECT 1 WHERE a = ?").bind("x").first()).toEqual({ q: "SELECT 1 WHERE a = ?", binds: ["x"] });
    expect((await db.prepare("SELECT 2").all()).results).toEqual([{ q: "SELECT 2", binds: [] }]);
    await db.prepare("UPDATE t SET a = ?").bind(1).run();
    await db.batch([db.prepare("DELETE FROM a"), db.prepare("DELETE FROM b WHERE x = ?").bind(2)]);
    await db.exec("PRAGMA x");
    expect(counter.n).toBe(5);
    expect(counter.ms).toBeGreaterThanOrEqual(0);
  });
  it("a statement only made (not run) is no round trip", () => {
    const { db, counter } = countD1(fakeD1());
    db.prepare("SELECT 1").bind(1);
    expect(counter.n).toBe(0);
  });
});

describe("requestLogLine (#3355)", () => {
  it("has where it ran and the D1 round trips, and never the query string", () => {
    const line = JSON.parse(requestLogLine("POST", "https://vault.example.com/api/login?t=secret-token", 200, 123, { colo: "NRT", clientIp: "203.0.113.9", asn: 1 }, { n: 4, ms: 37 }));
    expect(line).toEqual({ req: "POST", host: "vault.example.com", path: "/api/login", status: 200, ms: 123, colo: "NRT", d1: 4, d1_ms: 37 });
  });
  it("leaves out a colo that is not three capitals, and d1 when there is no database", () => {
    const line = JSON.parse(requestLogLine("GET", "https://vault.example.com/api/health", 200, 3, { colo: "NRT you@example.com" }, null));
    expect(line).toEqual({ req: "GET", host: "vault.example.com", path: "/api/health", status: 200, ms: 3 });
  });
});
