// The Worker in-process on node:sqlite (every migration applied) behind the D1 calls, for the tests that
// look at what one request does to the database (#3351: round trips; #3352: what a sign-in's answer carries).
// A batch is one round trip and one transaction, as in D1. Requests to ORIGIN go to the Worker's fetch.
import { timingSafeEqual } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.ts";

// crypto.subtle.timingSafeEqual is a Workers API; Node has it in node:crypto.
const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual?: (a: ArrayBufferView, b: ArrayBufferView) => boolean };
subtle.timingSafeEqual ??= (a, b) => timingSafeEqual(a, b);

export const ORIGIN = "https://vault.example.test";

/** node:sqlite behind the D1 calls the server uses; `count.trips` counts the round trips. */
export function sqliteD1() {
  const db = new DatabaseSync(":memory:");
  const dir = join(import.meta.dirname, "..", "migrations");
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".sql")).sort()) db.exec(readFileSync(join(dir, f), "utf8"));
  const count = { trips: 0, failBatch: null as RegExp | null };
  const exec = (q: string, args: unknown[]) => {
    const results = db.prepare(q).all(...(args.map((a) => (a === undefined ? null : typeof a === "boolean" ? Number(a) : a)) as never[])).map((r) => ({ ...(r as object) }));
    const isWrite = /^\s*(INSERT|UPDATE|DELETE|REPLACE)/i.test(q);
    const changes = isWrite ? Number((db.prepare("SELECT changes() AS n").get() as { n: number }).n) : 0;
    return { results, success: true, meta: { changes } };
  };
  const stmt = (q: string, args: unknown[] = []): unknown => ({
    q,
    bind: (...a: unknown[]) => stmt(q, a),
    first: async (col?: string) => {
      count.trips++;
      const r = exec(q, args).results[0] as Record<string, unknown> | undefined;
      return r === undefined ? null : col ? r[col] : r;
    },
    all: async () => (count.trips++, exec(q, args)),
    run: async () => (count.trips++, exec(q, args)),
    _exec: () => exec(q, args),
  });
  const D1 = {
    prepare: (q: string) => stmt(q),
    batch: async (ss: { q: string; _exec: () => unknown }[]) => {
      count.trips++;
      db.exec("BEGIN");
      try {
        if (count.failBatch && ss.some((s) => count.failBatch!.test(s.q))) throw new Error("D1_ERROR: batch refused (test)");
        const out = ss.map((s) => s._exec());
        db.exec("COMMIT");
        return out;
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    },
  };
  const rows = <T>(q: string, ...a: unknown[]) => db.prepare(q).all(...(a as never[])) as T[];
  return { D1: D1 as unknown as D1Database, count, rows };
}

type Json = Record<string, unknown>;
/**
 * Sends every request for ORIGIN to the Worker (with `vars` as its settings), from `device`. Keeps, by path,
 * the round trips to D1, the bodies sent and the answers. `extra(path)` is merged into a JSON body on its way.
 */
export function inProcess(vars: Record<string, string> = {}) {
  const store = sqliteD1();
  const env = { DB: store.D1, PEPPER: "ab".repeat(32), SIGNUP: "open", ...vars } as never;
  const device = { ip: "10.90.0.1", ua: "in-process-test/1" };
  const trips: Record<string, number[]> = {};
  const sent: Record<string, Json[]> = {};
  const got: Record<string, { status: number; body: Json }[]> = {};
  const hook = { extra: null as ((path: string) => Json | null) | null };
  const realFetch = globalThis.fetch;
  const call = async (input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> => {
    let req = new Request(input as RequestInfo, init);
    const url = new URL(req.url);
    if (url.origin !== ORIGIN) return realFetch(input, init);
    const headers = new Headers(req.headers);
    headers.set("cf-connecting-ip", device.ip);
    headers.set("user-agent", device.ua);
    let body: string | undefined;
    if (req.method !== "GET" && req.method !== "HEAD") {
      body = await req.text();
      try {
        const j = JSON.parse(body) as Json;
        const more = hook.extra?.(url.pathname);
        if (more) body = JSON.stringify({ ...j, ...more });
        (sent[url.pathname] ??= []).push(JSON.parse(body) as Json);
      } catch {}
    }
    req = new Request(req.url, { method: req.method, headers, body });
    const before = store.count.trips;
    const res = await worker.fetch(req, env, { waitUntil() {}, passThroughOnException() {} } as never);
    (trips[url.pathname] ??= []).push(store.count.trips - before);
    const copy = res.clone();
    (got[url.pathname] ??= []).push({ status: res.status, body: (await copy.json().catch(() => ({}))) as Json });
    return res;
  };
  return {
    store,
    device,
    trips,
    sent,
    got,
    hook,
    call,
    install: () => void (globalThis.fetch = call as typeof fetch),
    restore: () => void (globalThis.fetch = realFetch),
    last: <T>(m: Record<string, T[]>, path: string): T => m[path]![m[path]!.length - 1]!,
  };
}
