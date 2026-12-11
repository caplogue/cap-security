// Shared by the route files: the app's types, request helpers, rate limits and auth middleware.
import { type Context, type MiddlewareHandler } from "hono";
import { ID_RE, toB64url, utf8 } from "@cap/core/encoding";
import { isKdfOnLadder, type KdfParams } from "@cap/core/params";
import { type Config, type Env, POLICY } from "./config.ts";
import { constantTimeEqual, randomToken, sha256Hex } from "./util.ts";
import { auditKey, sealAudit } from "./auditchain.ts";
import { noteSignIn } from "./notify.ts";

export interface Session {
  tokenHash: string;
  accountId: string;
}

export type App = { Bindings: Env; Variables: { cfg: Config; session: Session } };
export type C = Context<App>;

/** JSON endpoints: the REST API and the remote MCP endpoint. */
export const isApiPath = (p: string) => p.startsWith("/api/") || p === "/mcp";

/** The path parameter `name` when it is a well-formed id (ID_RE), else null. */
export const idParam = (c: C, name = "id"): string | null => {
  const v = c.req.param(name) ?? "";
  return ID_RE.test(v) ? v : null;
};

/**
 * Attachments are optional (R2 binding FILES): null when on, else the 404 to answer.
 */
export function filesOff(c: C): Response | null {
  return c.env.FILES ? null : c.json({ error: "attachments are off" }, 404);
}

export const requireSession: MiddlewareHandler<App> = async (c, next) => {
  const m = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(c.req.header("authorization") ?? "");
  if (!m) return unauthorized(c);
  const tokenHash = await sha256Hex(utf8(m[1]!));
  const row = await c.env.DB.prepare(
    "SELECT s.account_id, s.created_at, s.last_seen_at, a.disabled_at, a.email_verified_at FROM session s JOIN account a ON a.id = s.account_id WHERE s.token_hash = ?",
  )
    .bind(tokenHash)
    .first<{ account_id: string; created_at: number; last_seen_at: number; disabled_at: number | null; email_verified_at: number | null }>();
  const now = Date.now();
  if (!row) return unauthorized(c);
  // turned off by the company's directory (SCIM): the session is over
  if (row.disabled_at !== null) {
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash).run();
    return c.json({ error: "account disabled" }, 403);
  }
  if (now - row.created_at > POLICY.sessionAbsoluteMs || now - row.last_seen_at > POLICY.sessionIdleMs) {
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash).run();
    return c.json({ error: "session expired" }, 401);
  }
  if (now - row.last_seen_at > POLICY.sessionTouchMs) {
    await c.env.DB.prepare("UPDATE session SET last_seen_at = ? WHERE token_hash = ?").bind(now, tokenHash).run();
  }
  // an address not yet proven (open sign-up with EMAIL_VERIFY=1): keeping items only
  if (row.email_verified_at === null && needsVerified(c.req.method, c.req.path)) {
    return c.json({ error: "email not verified" }, 403);
  }
  c.set("session", { tokenHash, accountId: row.account_id });
  await next();
};

/** Paths an account whose address is not proven may not change (any method but GET). */
export const NEEDS_VERIFIED = ["/api/aliases", "/api/vaults", "/api/emergency", "/api/family", "/api/domains", "/api/billing", "/api/contacts"];
export const needsVerified = (method: string, path: string) =>
  method !== "GET" && NEEDS_VERIFIED.some((p) => path === p || path.startsWith(p + "/"));

// ---------- helpers ----------

/** Every request that came through the onion relay is this one client (the relay's own address is never kept). */
export const ONION_IP = "onion";
/** Per-address limits of that one client are this many times higher: all Tor users share it. Per-email limits are not raised. */
export const ONION_LIMIT_FACTOR = 10;

/** True when the onion relay sent it: header x-cap-relay equals the secret ONION_RELAY_KEY. */
export function viaRelay(c: Context<App>): boolean {
  const key = c.env.ONION_RELAY_KEY ?? "";
  const given = c.req.header("x-cap-relay");
  return key.length >= 32 && given !== undefined && constantTimeEqual(given, key);
}

/**
 * The caller's address: "onion" through the relay, else cf-connecting-ip (Cloudflare always sets it).
 * An /api/ or /mcp request with neither never gets here: requireClientIp turns it away with 400, so callers
 * without an address are not all counted as one shared "unknown" (audit T-27).
 */
export const ipOf = (c: C) => (viaRelay(c) ? ONION_IP : (c.req.header("cf-connecting-ip") ?? "unknown"));

/** Middleware on /api/* and /mcp: a request with no cf-connecting-ip that did not come through the onion relay is refused (400). */
export const requireClientIp = async (c: C, next: () => Promise<void>) => {
  if (!viaRelay(c) && !(c.req.header("cf-connecting-ip") ?? "").trim()) return c.json({ error: "missing client address" }, 400);
  await next();
};

/** The max for a limit key: keys of the onion client itself (`…:onion`) get ONION_LIMIT_FACTOR times. */
export const limitFor = (key: string, max: number) => (key.endsWith(`:${ONION_IP}`) ? max * ONION_LIMIT_FACTOR : max);

/**
 * The key of a per-address request limit (`pre:`, `poll:`…). A direct caller is counted by its address, as
 * always. Through the onion relay every Tor user is the one address "onion": one shared key would let a single
 * person use up the room of every Tor user, so there the count is per `subject` (the email, the challenge id…)
 * instead, with the normal max (`pre:onion|<sha256>` does not end in ":onion", so it is not raised).
 */
export async function perIpKey(c: C, prefix: string, subject: string): Promise<string> {
  const ip = ipOf(c);
  return ip === ONION_IP ? `${prefix}:${ONION_IP}|${await sha256Hex(utf8(subject))}` : `${prefix}:${ip}`;
}

/**
 * Failure keys of a credential check (isLimited / recordFailure): `[own key, max]` plus, for a direct
 * caller, the shared `ip:<address>` key every check counts into. The onion client never gets `ip:onion`:
 * failures of one Tor user must not lock out the others (their own keys still stop each of them).
 */
export const withIpKey = (ip: string, own: [string, number]): [string, number][] =>
  ip === ONION_IP ? [own] : [own, [`ip:${ip}`, POLICY.loginMaxPerIp]];

export async function json(c: C): Promise<Record<string, unknown> | null> {
  try {
    const v = await c.req.json();
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export async function audit(c: C, accountId: string | null, kind: string) {
  const r = await c.env.DB.prepare("INSERT INTO audit (account_id, at, kind, ip) VALUES (?, ?, ?, ?)")
    .bind(accountId, Date.now(), kind, ipOf(c))
    .run();
  sealSoon(c);
  return r;
}

/** With AUDIT_KEY: seal the new audit rows into the chain after the response (the cron catches up on a failure). */
export function sealSoon(c: C) {
  const key = auditKey(c.env.AUDIT_KEY);
  if (!key) return;
  const p = sealAudit(c.env.DB, key).catch((e) => console.error("audit seal", String((e as Error).message).slice(0, 200)));
  try {
    c.executionCtx.waitUntil(p);
  } catch {
    // no execution context (not in a Worker request): the promise runs on its own
  }
}

export const kdfOf = (r: { kdf_m: number; kdf_t: number; kdf_p: number }): KdfParams => ({ m: r.kdf_m, t: r.kdf_t, p: r.kdf_p });

/** New KDF parameters must be on the public ladder (see prelogin.ts for why). */
export function parseKdf(v: unknown): KdfParams | null {
  if (!v || typeof v !== "object") return null;
  const k = v as KdfParams;
  const out = { m: k.m, t: k.t, p: k.p };
  return isKdfOnLadder(out) ? out : null;
}

export function parseIfMatch(c: C): number | null {
  const v = (c.req.header("if-match") ?? "").replace(/^W\//, "").replace(/"/g, "").trim();
  return /^\d{1,15}$/.test(v) ? Number(v) : null;
}

// Rate limit on failed logins: per (email, ip) and per ip. Through the onion relay only per (email, onion)
// = per account, so one Tor user's failures cannot lock the other Tor users out (withIpKey). The per-email
// max is the same either way.
export async function loginKeys(email: string, ip: string): Promise<[string, number][]> {
  return withIpKey(ip, [`e:${await sha256Hex(utf8(email))}|${ip}`, POLICY.loginMaxPerEmailIp]);
}

export async function isLimited(db: D1Database, keys: [string, number][], now: number): Promise<boolean> {
  const { results } = await db
    .prepare(`SELECT key, window_start, failures FROM login_limit WHERE key IN (${keys.map(() => "?").join(", ")})`)
    .bind(...keys.map(([k]) => k))
    .all<{ key: string; window_start: number; failures: number }>();
  return results.some((r) => {
    const max = limitFor(r.key, keys.find(([k]) => k === r.key)![1]);
    return now - r.window_start < POLICY.loginWindowMs && r.failures >= max;
  });
}

export function recordFailure(db: D1Database, keys: [string, number][], now: number) {
  const w = POLICY.loginWindowMs;
  const stmt = db.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       failures = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE failures + 1 END,
       window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END`,
  );
  return db.batch(keys.map(([k]) => stmt.bind(k, now, w)));
}

/** An invite code as issued by POST /api/admin/invites: 256 bits, base64url. */
export const inviteCodeOf = (v: unknown): string | null => (typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v) ? v : null);

/** Told of every call that passed ADMIN_TOKEN (the edition's operator alert; none in the open edition). Set once by index.ts. */
let onAdmin: ((c: C) => void) | undefined;
export const setAdminHook = (f: ((c: C) => void) | undefined) => {
  onAdmin = f;
};

// Admin API: Authorization: Bearer <ADMIN_TOKEN>. Off (404) when the secret is unset.
export const requireAdmin: MiddlewareHandler<App> = async (c, next) => {
  const cfg = c.get("cfg");
  if (!cfg.adminToken) return c.json({ error: "not found" }, 404);
  const ip = ipOf(c);
  const now = Date.now();
  // through the onion relay `admin:onion` is shared (raised ten times): the admin token is not random enough to count per guess
  const keys = withIpKey(ip, [`admin:${ip}`, POLICY.adminMaxPerIp]);
  if (await isLimited(c.env.DB, keys, now)) return c.json({ error: "too many attempts" }, 429);
  const given = /^Bearer (\S{1,512})$/.exec(c.req.header("authorization") ?? "")?.[1] ?? "";
  // Compare fixed-length digests in constant time, so neither the content nor
  // the length of the token leaks through timing.
  const ok = constantTimeEqual(await sha256Hex(utf8(given)), await sha256Hex(utf8(cfg.adminToken)));
  if (!ok) {
    await recordFailure(c.env.DB, keys, now);
    await audit(c, null, "admin_auth_fail");
    return unauthorized(c);
  }
  try {
    onAdmin?.(c);
  } catch (e) {
    console.error("admin hook", String(e).slice(0, 200));
  }
  await next();
};

export async function newSession(c: C, accountId: string, now: number) {
  await noteSignIn(c, accountId, now); // audit T-06: a new device mails the owner (before this session counts as known)
  const token = toB64url(randomToken());
  await c.env.DB.prepare("INSERT INTO session (token_hash, account_id, created_at, last_seen_at, ip, ua) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(await sha256Hex(utf8(token)), accountId, now, now, ipOf(c), (c.req.header("user-agent") ?? "").slice(0, 200))
    .run();
  return { token, idle_timeout_ms: POLICY.sessionIdleMs, expires_at: now + POLICY.sessionAbsoluteMs };
}

/** Turned off by the company's directory (SCIM)? Every way in checks this before a session is made. */
export async function isDisabled(c: C, accountId: string): Promise<boolean> {
  const r = await c.env.DB.prepare("SELECT disabled_at FROM account WHERE id = ?").bind(accountId).first<{ disabled_at: number | null }>();
  return r?.disabled_at != null;
}

/** Counts every request under `key` (per window) and says whether it is over `max`. */
export async function overLimit(c: C, key: string, max: number, windowMs: number = POLICY.loginWindowMs): Promise<boolean> {
  const now = Date.now();
  // One round trip: count this request and read the count back.
  const w = windowMs;
  const r = await c.env.DB.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       failures = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE failures + 1 END,
       window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END
     RETURNING failures`,
  )
    .bind(key, now, w)
    .first<{ failures: number }>();
  return (r?.failures ?? 0) > limitFor(key, max);
}

/** The 401 every authenticated route answers when the caller is not signed in. */
export const unauthorized = (c: Context, headers?: Record<string, string>) => c.json({ error: "unauthorized" }, 401, headers);
