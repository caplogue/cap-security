// 監査 T-07: failed sign-ins per email across every address (http.ts loginKeys / limitWait / recordFailure).
// Not a hard lock: the 10th failure makes the next try wait 1 min, the 20th 5 min, the 30th 15 min.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, inject, it } from "vitest";
import { DEFAULT_KDF, newId, newVaultKey, toB64url, wrap } from "@cap/core";
import { POLICY } from "../src/config.ts";
import { emailWaitMs, limitWait, loginKeys, recordFailure } from "../src/http.ts";

/** login_limit (migrations/0001) in node:sqlite behind the D1 calls http.ts uses. */
function d1(): D1Database {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE login_limit (key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, failures INTEGER NOT NULL)");
  const stmt = (q: string, args: unknown[] = []): unknown => ({
    bind: (...a: unknown[]) => stmt(q, a),
    first: async () => (db.prepare(q).get(...(args as never[])) as object | undefined) ?? null,
    run: async () => ({ meta: { changes: Number(db.prepare(q).run(...(args as never[])).changes) } }),
    all: async () => ({ results: db.prepare(q).all(...(args as never[])).map((r) => ({ ...(r as object) })) }),
    _run: () => db.prepare(q).run(...(args as never[])),
  });
  return { prepare: (q: string) => stmt(q), batch: async (ss: { _run: () => unknown }[]) => ss.map((s) => s._run()) } as unknown as D1Database;
}

describe("per-email failure limit (unit)", () => {
  it("the steps: 1 min at 10, 5 min at 20, 15 min from 30; nothing in between", () => {
    expect(POLICY.loginMaxPerEmail).toBe(30);
    expect([1, 9, 10, 11, 19, 20, 21, 29, 30, 31].map(emailWaitMs)).toEqual([0, 0, 60_000, 0, 0, 300_000, 0, 0, 900_000, 900_000]);
  });

  it("failures of one email from 30 different addresses: waits at 10 and 20, and the 31st try is refused (429)", async () => {
    const db = d1();
    const email = "victim@example.test";
    let now = 1_000_000;
    let at30 = 0;
    for (let i = 1; i <= 30; i++) {
      const keys = await loginKeys(email, `10.70.0.${i}`);
      expect(await limitWait(db, keys, now)).toBe(0); // each try comes after the last wait ended
      await recordFailure(db, keys, now);
      const wait = await limitWait(db, await loginKeys(email, "10.70.1.1"), now);
      if (i === 10) expect(wait).toBe(60);
      else if (i === 20) expect(wait).toBe(300);
      else if (i === 30) { expect(wait).toBe(900); at30 = now; }
      else expect(wait).toBe(0);
      now += wait * 1000 + 1;
    }
    // the 30 failures took 6 minutes, inside one 15-minute window
    expect(at30 - 1_000_000).toBeLessThan(POLICY.loginWindowMs);
    // the 31st try, from yet another address, a second later: 429 with the wait
    const now31 = at30 + 1_000;
    expect(await limitWait(db, await loginKeys(email, "10.70.2.1"), now31)).toBe(899);
    // through the onion relay the same per-email key counts
    expect(await limitWait(db, await loginKeys(email, "onion"), now31)).toBe(899);
    // another email is not touched
    expect(await limitWait(db, await loginKeys("other@example.test", "10.70.2.1"), now31)).toBe(0);
  });

  it("the wait ends by itself: after 10 failures the next try passes once the minute is over", async () => {
    const db = d1();
    const email = "owner@example.test";
    const t = 5_000_000;
    for (let i = 1; i <= 10; i++) await recordFailure(db, await loginKeys(email, `10.71.0.${i}`), t);
    const keys = await loginKeys(email, "10.71.1.1");
    expect(await limitWait(db, keys, t + 30_000)).toBe(30);
    expect(await limitWait(db, keys, t + 60_000)).toBe(0);
  });
});

describe("per-email failure limit (server)", () => {
  const base = inject("baseUrl");
  const uniq = (tag: string) => `${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const randomAk = () => toB64url(crypto.getRandomValues(new Uint8Array(32)));
  const ipFor = () => `10.72.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
  const post = (path: string, body: unknown, ip: string) =>
    fetch(base + path, { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify(body) });
  async function account(email: string): Promise<string> {
    const ak = randomAk();
    const r = await post("/api/register", {
      account_id: newId(), email, salt: toB64url(crypto.getRandomValues(new Uint8Array(16))), kdf: DEFAULT_KDF, ak,
      wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    }, ipFor());
    expect(r.status).toBe(201);
    return ak;
  }
  function sql(query: string) {
    execFileSync(process.execPath, [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--command", query], {
      cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8",
    });
  }
  /** As if the current wait of `email` had ended (the server's clock cannot be moved). */
  const endWait = (email: string) =>
    sql(`UPDATE login_limit SET window_start = window_start - 1000000 WHERE key = 'ew:${createHash("sha256").update(email).digest("hex")}'`);

  it("10 failures from 10 addresses: the 11th (even the right password) gets 429 with retry_after; another email passes; after the wait it passes", async () => {
    const email = uniq("spread");
    const ak = await account(email);
    for (let i = 0; i < 10; i++) expect((await post("/api/login", { email, ak: randomAk() }, ipFor())).status).toBe(401);
    const r = await post("/api/login", { email, ak }, ipFor());
    expect(r.status).toBe(429);
    const body = (await r.json()) as { retry_after: number };
    expect(body.retry_after).toBeGreaterThan(0);
    expect(body.retry_after).toBeLessThanOrEqual(60);
    expect(r.headers.get("retry-after")).toBe(String(body.retry_after));
    // another email from the same address is not touched
    const other = uniq("bystander");
    const otherAk = await account(other);
    expect((await post("/api/login", { email: other, ak: otherAk }, ipFor())).status).toBe(200);
    // once the minute is over, the owner gets in
    endWait(email);
    expect((await post("/api/login", { email, ak }, ipFor())).status).toBe(200);
  }, 60_000);

  it("30 failures in total from different addresses: the 31st is 429 with a 15-minute wait", async () => {
    const email = uniq("thirty");
    const ak = await account(email);
    const codes: number[] = [];
    for (let i = 1; i <= 30; i++) {
      codes.push((await post("/api/login", { email, ak: randomAk() }, ipFor())).status);
      if (i === 10 || i === 20) endWait(email);
    }
    expect(new Set(codes)).toEqual(new Set([401]));
    const r = await post("/api/login", { email, ak }, ipFor());
    expect(r.status).toBe(429);
    expect(((await r.json()) as { retry_after: number }).retry_after).toBeGreaterThan(300);
  }, 120_000);
});
