// ASVS V13.1.2・V13.1.3・V13.2.6: every outside call follows the documented rule (docs/OUTBOUND.md = src/outbound.ts).
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HOSTED_OUTBOUND } from "../src/outbound-hosted.ts";
import { BREAKER, OUTBOUND, OutboundRefused, type OutboundService, allowConfigured, allowLearned, hostAllowed, outFetch, resetBreakers, worstCaseMs } from "../src/outbound.ts";

const SRC = join(__dirname, "../src");
const DOC = join(__dirname, "../../../docs/OUTBOUND.md");
// the hosted edition's services are written up beside its code (the open edition has neither)
const HOSTED_DOC = join(__dirname, "../../../docs/cloud/OUTBOUND.md");
const files = (d: string): string[] => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? files(join(d, n)) : n.endsWith(".ts") ? [join(d, n)] : []));

describe("outbound configuration", () => {
  it("no raw fetch: every HTTP call in src goes through out()/outFetch() (or watchFetch for PRO)", () => {
    const raw: string[] = [];
    for (const f of files(SRC)) {
      if (f.endsWith("outbound.ts")) continue;
      readFileSync(f, "utf8").split("\n").forEach((line, i) => {
        if (/^\s*(\/\/|\*)/.test(line)) return;
        // a call of the global fetch or of an injected transport (fetchFn, get) not wrapped by out(...)
        if (/(?<![.\w])(fetch|fetchFn)\(|\bawait get\(/.test(line)) raw.push(`${f.slice(SRC.length + 1)}:${i + 1}: ${line.trim()}`);
      });
    }
    expect(raw).toEqual([]);
  });

  it("every service used in src has a rule, and every rule is used", () => {
    const used = new Set<string>();
    for (const f of files(SRC)) for (const m of readFileSync(f, "utf8").matchAll(/\bout(?:Fetch)?\("([a-z]+)"/g)) used.add(m[1]!);
    used.add("pro"); // through watchFetch (its own 10 s)
    expect([...used].sort()).toEqual(Object.keys(OUTBOUND).sort());
  });

  it("docs/OUTBOUND.md has the same numbers as OUTBOUND", () => {
    const doc = [DOC, HOSTED_DOC].filter((f) => existsSync(f)).map((f) => readFileSync(f, "utf8")).join("\n");
    const rows = new Map<string, unknown[]>();
    for (const m of doc.matchAll(/^\| `([a-z]+)` \|[^|]*\| (\d+) \| (\d+) \| (\d+) \| (\d+) \| ([^|]*) \|/gm)) {
      const hosts = m[6]!.trim() === "configured only" ? [] : [...m[6]!.matchAll(/`([^`]+)`/g)].map((x) => x[1]);
      rows.set(m[1]!, [Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]) * 1024 * 1024, hosts]);
    }
    expect([...rows.keys()].sort()).toEqual(Object.keys(OUTBOUND).sort());
    for (const [s, r] of Object.entries(OUTBOUND)) expect(rows.get(s), s).toEqual([r.timeoutMs, r.retries, r.backoffMs, r.maxBytes, r.hosts]);
  });

  it("timeouts are short and retries strictly limited (sync request–response)", () => {
    for (const [s, r] of Object.entries(OUTBOUND)) {
      expect(r.retries, s).toBeLessThanOrEqual(1);
      if (s !== "exoscale") expect(worstCaseMs(r), s).toBeLessThanOrEqual(31_000); // exoscale: cron only
    }
  });
});

describe("outFetch behaviour", () => {
  const ok = () => new Response("ok", { status: 200 });
  const busy = () => new Response("busy", { status: 503 });
  const sleeps: number[] = [];
  beforeEach(() => resetBreakers());
  const deps = (seq: (() => Response | Promise<Response>)[], calls: RequestInit[]) => ({
    fetch: (async (_u: RequestInfo | URL, init?: RequestInit) => {
      calls.push(init ?? {});
      return seq[Math.min(calls.length - 1, seq.length - 1)]!();
    }) as typeof fetch,
    sleep: async (ms: number) => void sleeps.push(ms),
    random: () => 0,
  });

  it("passes a timeout signal and redirect: manual on every try", async () => {
    const calls: RequestInit[] = [];
    await outFetch("cloudflare", "https://x.test/", {}, deps([ok], calls));
    expect(calls[0]!.signal).toBeInstanceOf(AbortSignal);
    expect(calls[0]!.redirect).toBe("manual");
  });

  it("GET: retries once on 503 after the backoff, then answers", async () => {
    const calls: RequestInit[] = [];
    sleeps.length = 0;
    const r = await outFetch("cloudflare", "https://x.test/", {}, deps([busy, ok], calls));
    expect(r.status).toBe(200);
    expect(calls.length).toBe(2);
    expect(sleeps).toEqual([OUTBOUND.cloudflare.backoffMs]);
  });

  it("GET: never more than retries + 1 tries", async () => {
    const calls: RequestInit[] = [];
    const r = await outFetch("cloudflare", "https://x.test/", {}, deps([busy], calls));
    expect(r.status).toBe(503);
    expect(calls.length).toBe(OUTBOUND.cloudflare.retries + 1);
  });

  it("POST is never retried (a charge or a mail must not happen twice)", async () => {
    const calls: RequestInit[] = [];
    const r = await outFetch("cloudflare", "https://x.test/", { method: "POST", body: "{}" }, deps([busy, ok], calls));
    expect(r.status).toBe(503);
    expect(calls.length).toBe(1);
  });

  it("a service with retries 0 tries once, also after a network error", async () => {
    const calls: RequestInit[] = [];
    const d = deps([ok], calls);
    d.fetch = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      calls.push(init ?? {});
      throw new TypeError("network");
    }) as typeof fetch;
    await expect(outFetch("turnstile", "https://x.test/", {}, d)).rejects.toThrow("network");
    expect(calls.length).toBe(1);
  });

  it("gives up after timeoutMs with a named error", async () => {
    const never = (async (_u: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_, rej) => init!.signal!.addEventListener("abort", () => rej(init!.signal!.reason)))) as typeof fetch;
    const t0 = Date.now();
    await expect(outFetch("notify", "https://x.test/", { method: "POST" }, { fetch: never })).rejects.toThrow(`notify: no answer within ${OUTBOUND.notify.timeoutMs} ms`);
    const took = Date.now() - t0;
    expect(took).toBeGreaterThanOrEqual(OUTBOUND.notify.timeoutMs - 50);
    expect(took).toBeLessThan(OUTBOUND.notify.timeoutMs + 2_000);
  }, 15_000);

  it("a caller's own abort is kept (not turned into a timeout, not retried)", async () => {
    const calls: RequestInit[] = [];
    const ac = new AbortController();
    const d = deps([ok], calls);
    d.fetch = (async (_u: RequestInfo | URL, init?: RequestInit) => {
      calls.push(init ?? {});
      ac.abort(new Error("caller stop"));
      throw init!.signal!.reason;
    }) as typeof fetch;
    await expect(outFetch("sso", "https://x.test/", { signal: ac.signal }, d)).rejects.toThrow("caller stop");
    expect(calls.length).toBe(1);
  });

  it("the services are the ones in the type", () => {
    const s: OutboundService[] = Object.keys(OUTBOUND) as OutboundService[];
    expect(s.length).toBe(15 + Object.keys(HOSTED_OUTBOUND).length);
  });
});

// ASVS V13.2.5・V15.3.2・V15.2.2・V16.5.2 (#1489)
describe("outbound guards", () => {
  beforeEach(() => resetBreakers());
  afterEach(() => vi.unstubAllGlobals());

  it("allowlist: the service's own hosts, https only", () => {
    expect(hostAllowed("cloudflare", "https://api.cloudflare.com/client/v4/zones")).toBe(true);
    expect(hostAllowed("cloudflare", "http://api.cloudflare.com/client/v4/zones")).toBe(false);
    expect(hostAllowed("cloudflare", "https://evil.example/")).toBe(false);
    expect(hostAllowed("cloudflare", "https://api.cloudflare.com.evil.example/")).toBe(false);
    expect(hostAllowed("access", "https://team.cloudflareaccess.com/cdn-cgi/access/certs")).toBe(true);
    expect(hostAllowed("access", "https://cloudflareaccess.com.evil.example/")).toBe(false);
    expect(hostAllowed("cloudflare", "https://169.254.169.254/latest/meta-data")).toBe(false);
    expect(hostAllowed("doh", "file:///etc/passwd")).toBe(false);
  });

  it("allowlist: hosts in the operator's configuration, and an IdP's own endpoints for sso only", () => {
    expect(hostAllowed("notify", "https://hooks.operator.example/x")).toBe(false);
    allowConfigured({ SUPPORT_NOTIFY_URL: "https://hooks.operator.example/x", SECRET: "not a url", N: 3 });
    expect(hostAllowed("notify", "https://hooks.operator.example/y")).toBe(true);
    allowLearned("sso", ["https://idp-keys.example/jwks", "not a url"]);
    expect(hostAllowed("sso", "https://idp-keys.example/jwks")).toBe(true);
    expect(hostAllowed("cloudflare", "https://idp-keys.example/jwks")).toBe(false);
  });

  it("a host outside the allowlist is refused before any connection", async () => {
    const real = vi.fn(async () => ok());
    vi.stubGlobal("fetch", real);
    await expect(outFetch("cloudflare", "https://evil.example/api", { method: "POST" })).rejects.toBeInstanceOf(OutboundRefused);
    expect(real).not.toHaveBeenCalled();
    await outFetch("cloudflare", "https://api.cloudflare.com/client/v4/x");
    expect(real).toHaveBeenCalledTimes(1);
  });

  it("a 30x is handed back, not followed", async () => {
    const calls: RequestInit[] = [];
    const r = await outFetch("legal", "https://x.test/terms", {}, deps([() => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } })], calls));
    expect(r.status).toBe(302);
    expect(r.ok).toBe(false);
    expect(calls.length).toBe(1);
    expect(calls[0]!.redirect).toBe("manual");
  });

  it("body cap: a HEAD answer is not capped (its Content-Length is the object size)", async () => {
    const max = OUTBOUND.doh.maxBytes;
    const r = await outFetch("doh", "https://x.test/", { method: "HEAD" }, deps([() => new Response(null, { headers: { "content-length": String(max + 1) } })], []));
    expect(r.headers.get("content-length")).toBe(String(max + 1));
  });
  it("body cap: a large Content-Length is refused, a long stream stops at maxBytes", async () => {
    const max = OUTBOUND.doh.maxBytes;
    await expect(outFetch("doh", "https://x.test/", {}, deps([() => new Response("x", { headers: { "content-length": String(max + 1) } })], []))).rejects.toThrow("larger than");
    const big = new Uint8Array(max + 10);
    const r = await outFetch("doh", "https://x.test/", {}, deps([() => new Response(new ReadableStream({ start(c) { c.enqueue(big.subarray(0, max)); c.enqueue(big.subarray(max)); c.close(); } }))], []));
    await expect(r.text()).rejects.toThrow("larger than");
    const small = await outFetch("doh", "https://x.test/", {}, deps([() => new Response("{}")], []));
    expect(await small.json()).toEqual({});
  });

  it("after 5 failures in a row a host is paused, then tried again", async () => {
    let t = 1_000_000;
    const calls: RequestInit[] = [];
    const d = { ...deps([() => new Response("down", { status: 500 })], calls), now: () => t };
    for (let i = 0; i < BREAKER.failures; i++) await outFetch("notify", "https://hook.test/", { method: "POST" }, d);
    expect(calls.length).toBe(BREAKER.failures);
    await expect(outFetch("notify", "https://hook.test/", { method: "POST" }, d)).rejects.toThrow("paused");
    expect(calls.length).toBe(BREAKER.failures);
    // another host of the same service is not paused
    await outFetch("notify", "https://other-hook.test/", { method: "POST" }, d);
    t += BREAKER.pauseMs + 1;
    await outFetch("notify", "https://hook.test/", { method: "POST" }, d);
    expect(calls.length).toBe(BREAKER.failures + 2);
  });

  it("a success clears the count", async () => {
    const calls: RequestInit[] = [];
    let n = 0;
    const d = deps([() => new Response(null, { status: ++n % 4 === 0 ? 200 : 500 })], calls);
    for (let i = 0; i < 12; i++) await outFetch("notify", "https://hook.test/", { method: "POST" }, d);
    expect(calls.length).toBe(12);
  });

  const deps = (seq: (() => Response)[], calls: RequestInit[]) => ({
    fetch: (async (_u: RequestInfo | URL, init?: RequestInit) => {
      calls.push(init ?? {});
      return seq[Math.min(calls.length - 1, seq.length - 1)]!();
    }) as typeof fetch,
    sleep: async () => {},
    random: () => 0,
  });
  const ok = () => new Response("ok", { status: 200 });
});
