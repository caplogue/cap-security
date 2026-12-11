// Several shared alias domains (ALIAS_DOMAIN and ALIAS_ROUTE_ZONE_ID comma-separated):
// the pool runs over every base, and each base's routing calls go to its own zone.
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import { isServerAliasDomain, pickAliasDomain, underServerAliasDomain } from "../src/aliaspool.ts";
import { addAliasRoute, enableRoutingSubdomain, removeAliasRoute, zoneFor } from "../src/routing.ts";

const PEPPER = "p".repeat(32);
const env = {
  DB: {} as D1Database,
  PEPPER,
  ALIAS_DOMAIN: "one.test, Two.test,three.test",
  ALIAS_ROUTE_ZONE_ID: "z1,z2,z3",
  ALIAS_ROUTE_WORKER: "w",
  ALIAS_ROUTE_TOKEN: "t",
};

function d1() {
  const s = new DatabaseSync(":memory:");
  s.exec(`CREATE TABLE alias (address TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'relay');
          CREATE TABLE forward_domain (domain TEXT PRIMARY KEY, token TEXT, status TEXT, intake TEXT, route_rule_id TEXT);
          CREATE TABLE alias_pool (domain TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
          CREATE TABLE alias_stock (address TEXT PRIMARY KEY, route_rule_id TEXT NOT NULL, created_at INTEGER NOT NULL);`);
  const prep = (q: string, args: unknown[] = []) => ({
    bind: (...a: unknown[]) => prep(q, a),
    all: async () => ({ results: s.prepare(q).all(...(args as never[])) }),
    first: async () => s.prepare(q).get(...(args as never[])) ?? null,
    run: async () => ({ meta: { changes: Number(s.prepare(q).run(...(args as never[])).changes) } }),
  });
  return { db: { prepare: (q: string) => prep(q) } as unknown as D1Database, s };
}

function recorder(status = 200) {
  const calls: { url: string; method: string; body: any }[] = [];
  const fn = (async (url: string, init: RequestInit) => {
    calls.push({ url, method: init.method ?? "GET", body: init.body ? JSON.parse(String(init.body)) : null });
    return new Response(JSON.stringify({ success: status < 300, result: { id: "r1" } }), { status });
  }) as unknown as typeof fetch;
  return { fn, calls };
}

describe("config with several alias domains", () => {
  it("keeps every base, the first as the default, and a zone per base", () => {
    const cfg = loadConfig(env);
    expect(cfg.aliasDomain).toBe("one.test");
    expect(cfg.aliasDomains).toEqual(["one.test", "two.test", "three.test"]);
    expect(cfg.aliasRouting?.zones).toEqual([
      { base: "one.test", zoneId: "z1" },
      { base: "two.test", zoneId: "z2" },
      { base: "three.test", zoneId: "z3" },
    ]);
  });
  it("fails closed when the zone ids do not match the domains", () => {
    expect(() => loadConfig({ ...env, ALIAS_ROUTE_ZONE_ID: "z1,z2" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...env, ALIAS_DOMAIN: "one.test", ALIAS_ROUTE_ZONE_ID: "z1,z2" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...env, ALIAS_DOMAIN: "one.test,bad domain" })).toThrow(ConfigError);
  });
  it("one domain still works as before", () => {
    const cfg = loadConfig({ ...env, ALIAS_DOMAIN: "one.test", ALIAS_ROUTE_ZONE_ID: "z1" });
    expect(cfg.aliasDomains).toEqual(["one.test"]);
    expect(cfg.aliasRouting).toEqual({ zoneId: "z1", worker: "w", token: "t" });
  });
});

describe("which domains are the server's", () => {
  const flat = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "one.test,two.test" });
  const pool = loadConfig({ ...env, ALIAS_POOL_SIZE: "2" });
  it("without a pool: any base", () => {
    expect(isServerAliasDomain(flat, "two.test")).toBe(true);
    expect(isServerAliasDomain(flat, "b.two.test")).toBe(false);
    expect(isServerAliasDomain(flat, "four.test")).toBe(false);
  });
  it("with a pool: letter subdomains of any base", () => {
    expect(isServerAliasDomain(pool, "c.three.test")).toBe(true);
    expect(isServerAliasDomain(pool, "three.test")).toBe(false);
    expect(isServerAliasDomain(pool, "c.four.test")).toBe(false);
  });
  it("users may not add any base or a name under one", () => {
    expect(underServerAliasDomain(pool, "two.test")).toBe(true);
    expect(underServerAliasDomain(pool, "mail.three.test")).toBe(true);
    expect(underServerAliasDomain(pool, "notthree.test")).toBe(false);
  });
});

describe("pool over several bases", () => {
  it("(random pick pinned to the first candidate) goes letter by letter across the bases, each subdomain turned on in its own zone", async () => {
    const cfg = loadConfig({ ...env, ALIAS_POOL_SIZE: "1", ALIAS_POOL_SKIP: "a" });
    const { db, s } = d1();
    const { fn, calls } = recorder();
    const got: string[] = [];
    for (let i = 0; i < 4; i++) {
      const d = (await pickAliasDomain(db, cfg, fn, () => 0))!;
      got.push(d);
      s.prepare("INSERT INTO alias (address) VALUES (?)").run(`x${i}@${d}`);
    }
    expect(got).toEqual(["b.one.test", "b.two.test", "b.three.test", "c.one.test"]);
    expect(calls.filter((c) => c.url.includes("/zones/")).map((c) => c.url.split("/zones/")[1])).toEqual([
      "z1/email/routing/dns",
      "z2/email/routing/dns",
      "z3/email/routing/dns",
      "z1/email/routing/dns",
    ]);
  });
});

describe("random pick", () => {
  it("spreads over every base and the letters a..h (minus skipped), and opens i.. only when those are full", async () => {
    const cfg = loadConfig({ ...env, ALIAS_POOL_SIZE: "150", ALIAS_POOL_SKIP: "a" });
    const { db, s } = d1();
    const { fn } = recorder();
    const seen = new Set<string>();
    for (let i = 0; i < 300; i++) seen.add((await pickAliasDomain(db, cfg, fn))!);
    expect([...seen].every((d) => /^[b-h]\.(one|two|three)\.test$/.test(d))).toBe(true);
    expect(new Set([...seen].map((d) => d.slice(2))).size).toBe(3);
    expect(new Set([...seen].map((d) => d[0])).size).toBeGreaterThan(4);
    // fill b..h on every base: the next address goes to i..p
    for (const l of "bcdefgh") for (const b of ["one", "two", "three"]) {
      const ins = s.prepare("INSERT INTO alias (address) VALUES (?)");
      for (let n = 0; n < 150; n++) ins.run(`${n}@${l}.${b}.test`);
    }
    expect(await pickAliasDomain(db, cfg, fn)).toMatch(/^[i-p]\.(one|two|three)\.test$/);
  });
  it("skips a subdomain that cannot be turned on and tries another", async () => {
    const cfg = loadConfig({ ...env, ALIAS_POOL_SIZE: "150" });
    const { db } = d1();
    let n = 0;
    const flaky = (async (url: string) => {
      if (url.includes("dns-query")) return new Response(JSON.stringify({ Status: 0 }));
      n++;
      return n === 1
        ? new Response(JSON.stringify({ success: false, errors: [{ message: "nope" }] }), { status: 500 })
        : new Response(JSON.stringify({ success: true, result: {} }));
    }) as unknown as typeof fetch;
    expect(await pickAliasDomain(db, cfg, flaky, () => 0)).toBe("a.two.test");
  });
});

describe("a base not yet in the DNS", () => {
  it("is never handed out (a .jp just bought answers NXDOMAIN); the others still are", async () => {
    const cfg = loadConfig({ ...env, ALIAS_POOL_SIZE: "150", ALIAS_POOL_SKIP: "a" });
    const { db } = d1();
    const doh: string[] = [];
    const fn = (async (url: string) => {
      if (url.includes("dns-query")) {
        doh.push(url);
        return new Response(JSON.stringify({ Status: url.includes("three.test") ? 3 : 0 }));
      }
      return new Response(JSON.stringify({ success: true, result: {} }));
    }) as unknown as typeof fetch;
    const seen = new Set<string>();
    for (let i = 0; i < 60; i++) seen.add((await pickAliasDomain(db, cfg, fn))!);
    expect([...seen].some((d) => d.endsWith(".three.test"))).toBe(false);
    expect([...seen].some((d) => d.endsWith(".one.test"))).toBe(true);
    expect([...seen].some((d) => d.endsWith(".two.test"))).toBe(true);
  });
  it("a DoH failure does not block the pool", async () => {
    const cfg = loadConfig({ ...env, ALIAS_DOMAIN: "one.test", ALIAS_ROUTE_ZONE_ID: "z1", ALIAS_POOL_SIZE: "150", ALIAS_POOL_SKIP: "a" });
    const { db } = d1();
    const fn = (async (url: string) =>
      url.includes("dns-query") ? new Response("down", { status: 502 }) : new Response(JSON.stringify({ success: true, result: {} }))) as unknown as typeof fetch;
    expect(await pickAliasDomain(db, cfg, fn, () => 0)).toBe("b.one.test");
  });
});

describe("routing per zone", () => {
  const rc = loadConfig(env).aliasRouting!;
  it("finds the zone of a domain or an address", () => {
    expect(zoneFor(rc, "x@b.two.test")).toBe("z2");
    expect(zoneFor(rc, "c.three.test")).toBe("z3");
    expect(zoneFor(rc, "x@elsewhere.test")).toBe("z1");
  });
  it("adds and enables in the right zone", async () => {
    const { fn, calls } = recorder();
    await addAliasRoute(rc, "abc@b.three.test", fn);
    await enableRoutingSubdomain(rc, "d.two.test", fn);
    expect(calls[0]!.url).toContain("/zones/z3/email/routing/rules");
    expect(calls[1]!.url).toContain("/zones/z2/email/routing/dns");
  });
  it("removes in the address's zone, or tries each zone when the address is not known", async () => {
    const one = recorder();
    await removeAliasRoute(rc, "r9", one.fn, "abc@b.two.test");
    expect(one.calls.map((c) => c.url.split("/zones/")[1]!.split("/")[0])).toEqual(["z2"]);
    const each = recorder(404);
    await removeAliasRoute(rc, "r9", each.fn);
    expect(each.calls.map((c) => c.url.split("/zones/")[1]!.split("/")[0])).toEqual(["z1", "z2", "z3"]);
  });
});
