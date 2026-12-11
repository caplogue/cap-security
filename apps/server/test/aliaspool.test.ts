// The alias-domain pool (src/aliaspool.ts): letter subdomains of ALIAS_DOMAIN, a fixed number of addresses each.
// D1 is stood in by node:sqlite; Email Routing by a fake fetch.
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import { isServerAliasDomain, onServerAliasDomain, pickAliasDomain } from "../src/aliaspool.ts";
import { forwardDomainOfIntake } from "../src/userdomain.ts";
import { ACCOUNTS_PER_STOCK, fillStock, STOCK_MAX, STOCK_MIN, stockTarget, takeStock } from "../src/aliasstock.ts";
const STOCK_TARGET = STOCK_MIN;
import { insertStockAlias } from "../src/aliases.ts";
import { POLICY } from "../src/config.ts";

const PEPPER = "p".repeat(32);
/** the random pick always takes the first candidate (a..h order) */
const first = () => 0;
const ROUTE = { ALIAS_ROUTE_ZONE_ID: "z1", ALIAS_ROUTE_WORKER: "w", ALIAS_ROUTE_TOKEN: "t" };

function d1() {
  const s = new DatabaseSync(":memory:");
  s.exec(`CREATE TABLE alias (address TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'relay');
          CREATE TABLE forward_domain (domain TEXT PRIMARY KEY, token TEXT, status TEXT, intake TEXT, route_rule_id TEXT);
          CREATE TABLE alias_pool (domain TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
          CREATE TABLE alias_stock (address TEXT PRIMARY KEY, route_rule_id TEXT NOT NULL, created_at INTEGER NOT NULL);
          CREATE TABLE account (id TEXT PRIMARY KEY);
          CREATE TABLE alias_retired (hash TEXT PRIMARY KEY, retired_at INTEGER NOT NULL);`);
  const prep = (q: string, args: unknown[] = []) => ({
    bind: (...a: unknown[]) => prep(q, a),
    all: async () => ({ results: s.prepare(q).all(...(args as never[])) }),
    first: async () => s.prepare(q).get(...(args as never[])) ?? null,
    run: async () => ({ meta: { changes: Number(s.prepare(q).run(...(args as never[])).changes) } }),
  });
  return { db: { prepare: (q: string) => prep(q) } as unknown as D1Database, s };
}

function fakeFetch(fail = false) {
  const enabled: string[] = [];
  const fn = (async (url: string, init: RequestInit) => {
    if (fail) return new Response(JSON.stringify({ success: false, errors: [{ message: "nope" }] }), { status: 403 });
    expect(url).toBe("https://api.cloudflare.com/client/v4/zones/z1/email/routing/dns");
    enabled.push(JSON.parse(String(init.body)).name);
    return new Response(JSON.stringify({ success: true, result: {} }));
  }) as unknown as typeof fetch;
  return { fn, enabled };
}

describe("ALIAS_POOL_* config", () => {
  const base = { DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ...ROUTE };
  it("parses size and skipped letters", () => {
    expect(loadConfig(base).aliasPool).toBeNull();
    expect(loadConfig({ ...base, ALIAS_POOL_SIZE: "150", ALIAS_POOL_SKIP: "a, C" }).aliasPool).toEqual({ size: 150, skip: ["a", "c"] });
  });
  it("fails closed on bad values or without routing", () => {
    expect(() => loadConfig({ ...base, ALIAS_POOL_SIZE: "0" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...base, ALIAS_POOL_SIZE: "500" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...base, ALIAS_POOL_SIZE: "150", ALIAS_POOL_SKIP: "ab" })).toThrow(ConfigError);
    expect(() => loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ALIAS_POOL_SIZE: "150" })).toThrow(ConfigError);
  });
});

describe("server alias domains", () => {
  const pool = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ...ROUTE, ALIAS_POOL_SIZE: "2" });
  const flat = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "alias.example.com" });
  it("with a pool: one-letter subdomains of the base, not the base (company mail) or deeper names", () => {
    expect(isServerAliasDomain(pool, "b.example.com")).toBe(true);
    expect(isServerAliasDomain(pool, "B.Example.com")).toBe(true);
    expect(isServerAliasDomain(pool, "example.com")).toBe(false);
    expect(isServerAliasDomain(pool, "bb.example.com")).toBe(false);
    expect(isServerAliasDomain(pool, "x.b.example.com")).toBe(false);
    expect(isServerAliasDomain(pool, "b.example.org")).toBe(false);
    expect(onServerAliasDomain(pool, "abc@c.example.com")).toBe(true);
    expect(onServerAliasDomain(pool, "me@example.com")).toBe(false);
  });
  it("without a pool: exactly ALIAS_DOMAIN", () => {
    expect(isServerAliasDomain(flat, "alias.example.com")).toBe(true);
    expect(isServerAliasDomain(flat, "a.alias.example.com")).toBe(false);
  });
});

describe("pickAliasDomain", () => {
  const cfg = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ...ROUTE, ALIAS_POOL_SIZE: "2", ALIAS_POOL_SKIP: "a" });

  it("(with the random pick pinned) fills b, then c, …; turns each subdomain on once; counts forward intakes too", async () => {
    const { db, s } = d1();
    const f = fakeFetch();
    expect(await pickAliasDomain(db, cfg, f.fn, first)).toBe("b.example.com");
    expect(await pickAliasDomain(db, cfg, f.fn, first)).toBe("b.example.com");
    expect(f.enabled).toEqual(["b.example.com"]);
    s.exec("INSERT INTO alias VALUES ('x1@b.example.com', 'relay'), ('own1@b.example.com', 'own')");
    expect(await pickAliasDomain(db, cfg, f.fn, first)).toBe("b.example.com");
    s.exec("INSERT INTO forward_domain VALUES ('mine.example', 't', 'active', 'fwd-t@b.example.com', 'r1')");
    expect(await pickAliasDomain(db, cfg, f.fn, first)).toBe("c.example.com");
    expect(f.enabled).toEqual(["b.example.com", "c.example.com"]);
    // a freed place on b is used again before c
    s.exec("DELETE FROM alias WHERE address = 'x1@b.example.com'");
    expect(await pickAliasDomain(db, cfg, f.fn, first)).toBe("b.example.com");
  });

  it("returns null when no subdomain can be turned on, and when every letter is full", async () => {
    const { db, s } = d1();
    expect(await pickAliasDomain(db, cfg, fakeFetch(true).fn, first)).toBeNull();
    expect(s.prepare("SELECT COUNT(*) AS n FROM alias_pool").get()).toEqual({ n: 0 });
    for (const l of "bcdefghijklmnopqrstuvwxyz") s.exec(`INSERT INTO alias VALUES ('1@${l}.example.com','relay'),('2@${l}.example.com','relay')`);
    expect(await pickAliasDomain(db, cfg, fakeFetch().fn, first)).toBeNull();
  });

  it("without a pool, ALIAS_DOMAIN itself", async () => {
    const { db } = d1();
    const flat = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "alias.example.com", ...ROUTE });
    expect(await pickAliasDomain(db, flat, fakeFetch().fn)).toBe("alias.example.com");
  });
});

describe("forward intake lookup", () => {
  it("finds a routed intake by its full address, an older one by token on the server domain", async () => {
    const { db, s } = d1();
    s.exec(`INSERT INTO forward_domain VALUES ('new.example', '00000000000000aa', 'active', 'fwd-00000000000000aa@c.example.com', 'r1'),
                                             ('old.example', '00000000000000bb', 'active', NULL, NULL),
                                             ('wait.example', '00000000000000cc', 'pending', 'fwd-00000000000000cc@b.example.com', 'r2')`);
    const ours = (d: string) => /^[a-z]\.example\.com$/.test(d);
    expect(await forwardDomainOfIntake(db, "fwd-00000000000000aa@c.example.com", ours)).toBe("new.example");
    // the same token on another subdomain is not that intake
    expect(await forwardDomainOfIntake(db, "fwd-00000000000000aa@b.example.com", ours)).toBeNull();
    expect(await forwardDomainOfIntake(db, "fwd-00000000000000bb@b.example.com", ours)).toBe("old.example");
    expect(await forwardDomainOfIntake(db, "fwd-00000000000000cc@b.example.com", ours)).toBeNull();
    expect(await forwardDomainOfIntake(db, "fwd-00000000000000aa@c.example.org", ours)).toBeNull();
  });
});

describe("ready-made aliases (src/aliasstock.ts)", () => {
  const cfg = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ...ROUTE, ALIAS_POOL_SIZE: "150" });
  function routing(fail = false) {
    const rules: string[] = [];
    const fn = (async (url: string, init: RequestInit) => {
      if (url.endsWith("/email/routing/dns")) return new Response(JSON.stringify({ success: true, result: {} }));
      if (fail) return new Response(JSON.stringify({ success: false, errors: [{ message: "nope" }] }), { status: 403 });
      rules.push(JSON.parse(String(init.body)).matchers[0].value);
      return new Response(JSON.stringify({ success: true, result: { id: `r${rules.length}` } }));
    }) as unknown as typeof fetch;
    return { fn, rules };
  }

  it("fills up to the target with routed addresses on pool subdomains, and not past it", async () => {
    const { db, s } = d1();
    const r = routing();
    expect(await fillStock(db, cfg, r.fn)).toBe(STOCK_TARGET);
    const rows = s.prepare("SELECT address, route_rule_id FROM alias_stock").all() as { address: string; route_rule_id: string }[];
    expect(rows).toHaveLength(STOCK_TARGET);
    for (const row of rows) expect(row.address).toMatch(/^[a-z0-9.]+@[a-h]\.example\.com$/);
    expect(new Set(rows.map((x) => x.address))).toEqual(new Set(r.rules));
    expect(await fillStock(db, cfg, r.fn)).toBe(0);
  });

  it("takes each address once, then reports empty", async () => {
    const { db, s } = d1();
    await fillStock(db, cfg, routing().fn);
    const seen = new Set<string>();
    for (let i = 0; i < STOCK_TARGET; i++) {
      const t = await takeStock(db, cfg);
      expect(t).not.toBeNull();
      seen.add(t!.address);
    }
    expect(seen.size).toBe(STOCK_TARGET);
    expect(await takeStock(db, cfg)).toBeNull();
    expect(s.prepare("SELECT COUNT(*) AS n FROM alias_stock").get()).toEqual({ n: 0 });
  });

  it("stock counts toward a subdomain's size; a refusing API adds nothing", async () => {
    const { db, s } = d1();
    expect(await fillStock(db, cfg, routing(true).fn)).toBe(0);
    const small = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "example.com", ...ROUTE, ALIAS_POOL_SIZE: "1" });
    await fillStock(db, small, routing().fn);
    const per = s.prepare("SELECT substr(address, instr(address,'@')+1) AS d, COUNT(*) AS n FROM alias_stock GROUP BY d").all() as { n: number }[];
    for (const p of per) expect(p.n).toBe(1);
  });

  it("grows the target with the number of accounts, between the floor and the ceiling", () => {
    expect(stockTarget(0)).toBe(STOCK_MIN);
    expect(stockTarget(STOCK_MIN * ACCOUNTS_PER_STOCK)).toBe(STOCK_MIN);
    expect(stockTarget(STOCK_MIN * ACCOUNTS_PER_STOCK + 1)).toBe(STOCK_MIN + 1);
    expect(stockTarget(2000)).toBe(Math.max(STOCK_MIN, 2000 / ACCOUNTS_PER_STOCK));
    expect(stockTarget(10_000_000)).toBe(STOCK_MAX);
  });

  it("keeps more ready when there are more accounts, and a call adds at most `max`", async () => {
    const { db, s } = d1();
    const ins = s.prepare("INSERT INTO account (id) VALUES (?)");
    for (let i = 0; i < 1000; i++) ins.run(`a${i}`);
    const target = stockTarget(1000);
    expect(target).toBeGreaterThan(STOCK_MIN);
    const r = routing();
    expect(await fillStock(db, cfg, r.fn, 20)).toBe(20);
    expect(await fillStock(db, cfg, r.fn)).toBe(target - 20);
    expect(s.prepare("SELECT COUNT(*) AS n FROM alias_stock").get()).toEqual({ n: target });
    expect(await fillStock(db, cfg, r.fn)).toBe(0);
  });

  it("is off without per-address routing", async () => {
    const { db } = d1();
    const flat = loadConfig({ DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "alias.example.com" });
    expect(await fillStock(db, flat, routing().fn)).toBe(0);
    expect(await takeStock(db, flat)).toBeNull();
  });
});

describe("insertStockAlias", () => {
  function full() {
    const { db, s } = d1();
    s.exec(`DROP TABLE alias; CREATE TABLE alias (id TEXT, account_id TEXT, address TEXT PRIMARY KEY, commitment TEXT, created_at INTEGER,
            disabled_at INTEGER, bound INTEGER, route_rule_id TEXT, kind TEXT NOT NULL DEFAULT 'relay')`);
    return { db, s };
  }
  it("stores the ready-made address with its rule, unbound", async () => {
    const { db, s } = full();
    const r = await insertStockAlias(db, "acc1", null, { address: "q@a.example.com", ruleId: "r1" });
    expect(r).toMatchObject({ ok: true, address: "q@a.example.com", bound: false });
    expect(s.prepare("SELECT account_id, route_rule_id, bound FROM alias").get()).toEqual({ account_id: "acc1", route_rule_id: "r1", bound: 0 });
  });
  it("refuses an address already in use (409) and does not put it back", async () => {
    const { db, s } = full();
    await insertStockAlias(db, "acc1", null, { address: "q@a.example.com", ruleId: "r1" });
    const r = await insertStockAlias(db, "acc2", null, { address: "q@a.example.com", ruleId: "r1" });
    expect(r).toMatchObject({ ok: false, status: 409 });
    expect(s.prepare("SELECT COUNT(*) AS n FROM alias_stock").get()).toEqual({ n: 0 });
  });
  it("at the account limit refuses (429) and gives the address back to the stock", async () => {
    const { db, s } = full();
    const ins = s.prepare("INSERT INTO alias (id, account_id, address) VALUES (?, 'acc1', ?)");
    for (let i = 0; i < POLICY.maxAliasesPerAccount; i++) ins.run(`i${i}`, `x${i}@a.example.com`);
    const r = await insertStockAlias(db, "acc1", null, { address: "q@a.example.com", ruleId: "r9" });
    expect(r).toMatchObject({ ok: false, status: 429 });
    expect(s.prepare("SELECT address, route_rule_id FROM alias_stock").get()).toEqual({ address: "q@a.example.com", route_rule_id: "r9" });
  });
});
