// Every HTTP call the server makes to another service goes through here (ASVS V13.1.2・V13.1.3・V13.2.6,
// V13.2.5・V15.3.2・V15.2.2・V16.5.2).
//
// The table below is the documented configuration; docs/OUTBOUND.md is its prose (the same numbers, plus what
// happens when a limit is reached). test/outbound.unit.test.ts checks that the code follows it and that no raw
// fetch() remains in src outside this file.
//
// Rules for every service:
//   - a short timeout (AbortSignal.timeout); a caller's own signal still applies (AbortSignal.any)
//   - retries only for GET/HEAD (idempotent), at most OUTBOUND[s].retries times, only on a network
//     error/timeout or 429/502/503/504, after backoff (exponential from backoffMs, plus up to 50% jitter)
//   - POST/PUT/PATCH/DELETE are never retried here (a charge, a mail, a route rule must not be done twice);
//     the cron that called them tries again on its next run
//   - only to an allowed host: the service's own hosts below, or a host the operator configured in an
//     environment variable (allowConfigured, called by loadConfig); anything else throws before connecting
//   - redirects are not followed (redirect: "manual"): a 3xx comes back as a not-ok response
//   - the response body is capped at OUTBOUND[s].maxBytes (Content-Length checked first, then while reading)
//   - after 5 failures in a row (network error, timeout, 5xx) to one host, calls to it are paused for 30 s
//     (they throw at once), so a dead service does not hold every request for its timeout
//   - parallel connections: Workers allow 6 open outbound connections per invocation and queue the rest
//     (the runtime, no error); the code calls outside services one after another, except the backup copy
//     (2 at once: read R2 + write Exoscale). So the effective cap is the runtime's 6.

/** The services of every edition. The hosted edition adds its own (payments, stores, backups: HOSTED_OUTBOUND). */
export type CoreService =
  | "turnstile" // Cloudflare Turnstile siteverify
  | "mail" // the mail API (ZeptoMail-compatible: code mails, operator alerts, domain mails)
  | "relay" // the alias relay API
  | "sso" // the company IdP (OIDC discovery + token)
  | "access" // Cloudflare Access certs
  | "cloudflare" // Cloudflare API (Email Routing rules, zones)
  | "doh" // Cloudflare DNS over HTTPS (TXT, NS)
  | "notify" // the support notification hook (SUPPORT_NOTIFY_URL)
  | "legal" // the legal pages fetched from the company site
  | "pro" // PRO: the customer's site (watch + verify)
  | "passkeys" // 2factorauth/passkeys: the sites that accept passkeys (#1671, daily)
  | "worldid" // World ID 4.0 proof verification (developer.world.org/api/v4/verify, #568)
  | "push" // Web Push: the browser's push service, at the endpoint the browser gave (#2704)
  | "fcm" // the Android app's notifications: Google's OAuth token and FCM HTTP v1 (#3646)
  | "logwatch"; // the log watch the audit rows are forwarded to (LOGWATCH_URL, src/logwatch.ts, #3723)
import { HOSTED_OUTBOUND } from "./outbound-hosted.ts";

export type OutboundService = CoreService | keyof typeof HOSTED_OUTBOUND;

export type OutboundRule = {
  /** whole request (connect + headers) must finish within this, else AbortError → caller's failure path */
  timeoutMs: number;
  /** extra tries for GET/HEAD only */
  retries: number;
  /** first backoff; doubles each try */
  backoffMs: number;
  /** largest response body read */
  maxBytes: number;
  /** hosts in the code (exact, or "*.suffix"); hosts from the operator's configuration are added at run time */
  hosts: string[];
};

export const MB = 1024 * 1024;

export const OUTBOUND: Record<OutboundService, OutboundRule> = {
  turnstile: { timeoutMs: 5_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: ["challenges.cloudflare.com"] },
  mail: { timeoutMs: 10_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: ["api.resend.com"] },
  relay: { timeoutMs: 15_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: [] },
  sso: { timeoutMs: 5_000, retries: 1, backoffMs: 200, maxBytes: 1 * MB, hosts: [] },
  access: { timeoutMs: 5_000, retries: 1, backoffMs: 200, maxBytes: 1 * MB, hosts: ["*.cloudflareaccess.com"] },
  cloudflare: { timeoutMs: 10_000, retries: 1, backoffMs: 500, maxBytes: 1 * MB, hosts: ["api.cloudflare.com"] },
  doh: { timeoutMs: 5_000, retries: 1, backoffMs: 200, maxBytes: 1 * MB, hosts: ["cloudflare-dns.com"] },
  notify: { timeoutMs: 5_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: [] },
  legal: { timeoutMs: 5_000, retries: 1, backoffMs: 200, maxBytes: 2 * MB, hosts: [] },
  pro: { timeoutMs: 10_000, retries: 0, backoffMs: 0, maxBytes: 2 * MB, hosts: [] },
  passkeys: { timeoutMs: 10_000, retries: 1, backoffMs: 500, maxBytes: 4 * MB, hosts: ["passkeys-api.2fa.directory"] },
  worldid: { timeoutMs: 10_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: ["developer.world.org"] },
  push: { timeoutMs: 5_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: ["fcm.googleapis.com", "updates.push.services.mozilla.com", "*.push.services.mozilla.com", "*.notify.windows.com", "web.push.apple.com"] },
  fcm: { timeoutMs: 5_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: ["oauth2.googleapis.com", "fcm.googleapis.com"] },
  logwatch: { timeoutMs: 5_000, retries: 0, backoffMs: 0, maxBytes: 1 * MB, hosts: [] },
  ...HOSTED_OUTBOUND,
};

/** the most any single call can take: every try timing out plus the backoffs between (without jitter: ×1.5 max) */
export function worstCaseMs(r: OutboundRule): number {
  let t = r.timeoutMs * (r.retries + 1);
  for (let i = 0; i < r.retries; i++) t += r.backoffMs * 2 ** i * 1.5;
  return t;
}

const RETRY_STATUS = new Set([429, 502, 503, 504]);
const idempotent = (init?: RequestInit, input?: RequestInfo | URL) => {
  const m = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
  return m === "GET" || m === "HEAD";
};

// ---------- allowlist ----------

/** hosts named in the operator's configuration (any env value that is or holds an http(s) URL) */
const configured = new Set<string>();
/** hosts learned from a configured service's own answer (the IdP's discovery document), per service */
const learned = new Map<OutboundService, Set<string>>();

/** Adds every http(s) host in the Worker's environment (operator-set vars) to the allowlist. Cheap; called by loadConfig. */
export function allowConfigured(env: object): void {
  for (const v of Object.values(env)) {
    if (typeof v !== "string" || !v.includes("://")) continue;
    for (const m of v.matchAll(/\bhttps?:\/\/([a-z0-9.-]+)/gi)) configured.add(m[1]!.toLowerCase());
  }
}

/** Allows the hosts of `urls` for `service` only (the endpoints a configured IdP publishes). */
export function allowLearned(service: OutboundService, urls: string[]): void {
  const set = learned.get(service) ?? new Set<string>();
  for (const u of urls) {
    try {
      set.add(new URL(u).hostname.toLowerCase());
    } catch {
      /* not a URL: nothing to allow */
    }
  }
  learned.set(service, set);
}

const matches = (host: string, pattern: string) => (pattern.startsWith("*.") ? host.endsWith(pattern.slice(1)) : host === pattern);

/** Is `url` a destination `service` may call? */
export function hostAllowed(service: OutboundService, url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  const h = u.hostname.toLowerCase();
  if (configured.has(h) || learned.get(service)?.has(h)) return true;
  return u.protocol === "https:" && OUTBOUND[service].hosts.some((p) => matches(h, p));
}

export class OutboundRefused extends Error {}

// ---------- pause after repeated failures (circuit breaker) ----------

export const BREAKER = { failures: 5, pauseMs: 30_000 };
const breaker = new Map<string, { fails: number; until: number }>();

const breakerKey = (service: OutboundService, url: string) => `${service} ${new URL(url).host}`;
function failed(key: string, now: number) {
  const b = breaker.get(key) ?? { fails: 0, until: 0 };
  b.fails++;
  if (b.fails >= BREAKER.failures) {
    b.until = now + BREAKER.pauseMs;
    b.fails = 0;
  }
  breaker.set(key, b);
}

/** tests: forget every pause */
export function resetBreakers(): void {
  breaker.clear();
}

// ---------- body cap ----------

function capped(r: Response, service: OutboundService, max: number): Response {
  const len = Number(r.headers.get("content-length") || 0);
  if (len > max) {
    r.body?.cancel().catch(() => {});
    throw new Error(`${service}: answer larger than ${max} bytes`);
  }
  if (!r.body) return r;
  let n = 0;
  const limit = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, ctl) {
      n += chunk.byteLength;
      if (n > max) ctl.error(new Error(`${service}: answer larger than ${max} bytes`));
      else ctl.enqueue(chunk);
    },
  });
  return new Response(r.body.pipeThrough(limit), { status: r.status, statusText: r.statusText, headers: r.headers });
}

export type OutboundDeps = { fetch?: typeof fetch; sleep?: (ms: number) => Promise<void>; random?: () => number; now?: () => number };

/** fetch() under the rule of `service`. */
export async function outFetch(service: OutboundService, input: RequestInfo | URL, init: RequestInit = {}, deps: OutboundDeps = {}): Promise<Response> {
  const rule = OUTBOUND[service];
  const url = input instanceof Request ? input.url : String(input);
  // the allowlist guards the network: an injected transport (a test's fake) is not the network
  const real = !deps.fetch || deps.fetch === globalThis.fetch;
  if (real && !hostAllowed(service, url)) throw new OutboundRefused(`${service}: ${new URL(url).host || url} is not an allowed destination`);
  const f = deps.fetch ?? globalThis.fetch; // looked up per call: tests stub the global
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const random = deps.random ?? Math.random;
  const now = deps.now ?? Date.now;
  const key = breakerKey(service, url);
  const paused = breaker.get(key);
  if (paused && paused.until > now()) throw new Error(`${service}: paused after ${BREAKER.failures} failures in a row`);
  const tries = idempotent(init, input) ? rule.retries + 1 : 1;
  for (let i = 0; ; i++) {
    const t = AbortSignal.timeout(rule.timeoutMs);
    const signal = init.signal ? AbortSignal.any([init.signal, t]) : t;
    try {
      const r = await f(input, { redirect: "manual", ...init, signal });
      if (r.status >= 500) failed(key, now());
      else breaker.delete(key);
      if (i + 1 < tries && RETRY_STATUS.has(r.status)) {
        await r.body?.cancel().catch(() => {}); // release the connection before trying again
      } else {
        // HEAD has no body: its Content-Length is the size of the object, not of this answer (12/30: a 16.7 MB dump failed the backup's read-back)
        return (init.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase() === "HEAD" ? r : capped(r, service, rule.maxBytes);
      }
    } catch (err) {
      if (!init.signal?.aborted) failed(key, now());
      if (init.signal?.aborted || i + 1 >= tries) {
        if (t.aborted && !init.signal?.aborted) throw new Error(`${service}: no answer within ${rule.timeoutMs} ms`, { cause: err });
        throw err;
      }
    }
    await sleep(rule.backoffMs * 2 ** i * (1 + random() * 0.5));
  }
}

/** a fetch-shaped function bound to `service` (for code that takes `fetchFn: typeof fetch`) */
export const out = (service: OutboundService, deps: OutboundDeps = {}): typeof fetch =>
  ((input: RequestInfo | URL, init?: RequestInit) => outFetch(service, input, init, deps)) as typeof fetch;
