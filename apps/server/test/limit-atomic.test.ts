// ASVS V15.4.2 (#1497): failure limits count first, then check (http.ts claimAttempt / failAttempt /
// releaseAttempts). N parallel wrong guesses must not all be checked because each read "under the max"
// before any failure was written.
import { DatabaseSync } from "node:sqlite";
import type { Context } from "hono";
import { describe, expect, inject, it } from "vitest";
import { DEFAULT_KDF, newId, newVaultKey, toB64url, wrap } from "@cap/core";
import { POLICY } from "../src/config.ts";
import { claimAttempt, failAttempt, limitWait, loginKeys, releaseAttempts, withIpKey } from "../src/http.ts";

/** login_limit in node:sqlite behind the D1 calls http.ts uses; every call yields, like a real round trip. */
function d1(): D1Database {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE login_limit (key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, failures INTEGER NOT NULL)");
  const tick = () => new Promise((r) => setTimeout(r, 0));
  const exec = (q: string, args: unknown[]) =>
    /RETURNING/.test(q) ? { results: db.prepare(q).all(...(args as never[])).map((r) => ({ ...(r as object) })) } : db.prepare(q).run(...(args as never[]));
  const stmt = (q: string, args: unknown[] = []): unknown => ({
    bind: (...a: unknown[]) => stmt(q, a),
    first: async () => (await tick(), (db.prepare(q).get(...(args as never[])) as object | undefined) ?? null),
    run: async () => (await tick(), { meta: { changes: Number(db.prepare(q).run(...(args as never[])).changes) } }),
    all: async () => (await tick(), { results: db.prepare(q).all(...(args as never[])).map((r) => ({ ...(r as object) })) }),
    _exec: () => exec(q, args),
  });
  return {
    prepare: (q: string) => stmt(q),
    batch: async (ss: { _exec: () => unknown }[]) => (await tick(), ss.map((s) => s._exec())),
  } as unknown as D1Database;
}

const ctx = (db: D1Database) => ({ env: { DB: db } }) as unknown as Context;
const failures = (db: D1Database, key: string) =>
  db.prepare("SELECT failures FROM login_limit WHERE key = ?").bind(key).first<{ failures: number }>().then((r) => r?.failures ?? 0);

describe("count first, then check (unit)", () => {
  it("3N parallel wrong guesses against a max of N: at most N are checked", async () => {
    const db = d1();
    const N = 10;
    const keys = withIpKey("10.80.0.1", ["admin:10.80.0.1", N]);
    const now = 1_000_000;
    let checked = 0;
    await Promise.all(
      Array.from({ length: 3 * N }, async () => {
        const c = ctx(db);
        if ((await claimAttempt(c, keys, now)) > 0) return;
        checked++;
        await new Promise((r) => setTimeout(r, 5)); // the credential check takes a while
        await failAttempt(c, keys, now);
        await releaseAttempts(c);
      }),
    );
    expect(checked).toBeLessThanOrEqual(N);
    expect(checked).toBe(N);
    expect(await failures(db, "admin:10.80.0.1")).toBe(N);
    expect(await limitWait(db, keys, now)).toBeGreaterThan(0);
  });

  it("a try that did not fail comes back off the count", async () => {
    const db = d1();
    const keys = await loginKeys("ok@example.test", "10.80.0.2");
    const now = 2_000_000;
    for (let i = 0; i < POLICY.loginMaxPerIp + 5; i++) {
      const c = ctx(db);
      expect(await claimAttempt(c, keys, now)).toBe(0);
      await releaseAttempts(c); // the password was right
    }
    for (const [k] of keys) expect(await failures(db, k)).toBe(0);
  });

  it("parallel failures of one email still hit the 10th-failure wait (no step skipped)", async () => {
    const db = d1();
    const email = "steps@example.test";
    const now = 3_000_000;
    await Promise.all(
      Array.from({ length: 12 }, async (_, i) => {
        const keys = await loginKeys(email, `10.81.0.${i}`);
        const c = ctx(db);
        if ((await claimAttempt(c, keys, now)) > 0) return;
        await failAttempt(c, keys, now);
        await releaseAttempts(c);
      }),
    );
    expect(await limitWait(db, await loginKeys(email, "10.81.1.1"), now)).toBe(60);
  });
});

describe("count first, then check (server)", () => {
  const base = inject("baseUrl");
  const post = (path: string, body: unknown, ip: string) =>
    fetch(base + path, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify(body) });
  const randomAk = () => toB64url(crypto.getRandomValues(new Uint8Array(32)));

  it("3N parallel wrong sign-ins for one email from one address (N = loginMaxPerEmailIp): at most N get 401, the rest 429", async () => {
    const email = `atomic-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
    const r = await post("/api/register", {
      account_id: newId(), email, salt: toB64url(crypto.getRandomValues(new Uint8Array(16))), kdf: DEFAULT_KDF, ak: randomAk(),
      wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    }, `10.82.9.${Math.floor(Math.random() * 250)}`);
    expect(r.status).toBe(201);
    const N = POLICY.loginMaxPerEmailIp;
    const ip = `10.82.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
    const codes = await Promise.all(Array.from({ length: 3 * N }, () => post("/api/login", { email, ak: randomAk() }, ip).then((x) => x.status)));
    expect(codes.filter((s) => s === 401).length).toBeLessThanOrEqual(N);
    expect(codes.filter((s) => s !== 401 && s !== 429)).toEqual([]);
  }, 120_000);

  it("right sign-ins from one address do not use up its failure room", async () => {
    const email = `atomic-ok-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
    const ak = randomAk();
    const ip = `10.83.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
    const r = await post("/api/register", {
      account_id: newId(), email, salt: toB64url(crypto.getRandomValues(new Uint8Array(16))), kdf: DEFAULT_KDF, ak,
      wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    }, ip);
    expect(r.status).toBe(201);
    for (let i = 0; i < POLICY.loginMaxPerEmailIp + 2; i++) expect((await post("/api/login", { email, ak }, ip)).status).toBe(200);
  }, 120_000);
});
