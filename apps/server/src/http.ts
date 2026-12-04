// Shared by the route files: the app's types, request helpers, rate limits and auth middleware.
import { type Context, type MiddlewareHandler } from "hono";
import { ID_RE, toB64url, utf8 } from "@cap/core/encoding";
import { isKdfOnLadder, type KdfParams } from "@cap/core/params";
import { type Config, type Env, POLICY } from "./config.ts";
import { constantTimeEqual, randomToken, sha256Hex } from "./util.ts";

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

export const ipOf = (c: C) => c.req.header("cf-connecting-ip") ?? "unknown";

export async function json(c: C): Promise<Record<string, unknown> | null> {
  try {
    const v = await c.req.json();
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export const audit = (c: C, accountId: string | null, kind: string) =>
  c.env.DB.prepare("INSERT INTO audit (account_id, at, kind, ip) VALUES (?, ?, ?, ?)")
    .bind(accountId, Date.now(), kind, ipOf(c))
    .run();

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

// Rate limit on failed logins, per (email, ip) and per ip.
export async function loginKeys(email: string, ip: string): Promise<[string, number][]> {
  return [
    [`e:${await sha256Hex(utf8(email))}|${ip}`, POLICY.loginMaxPerEmailIp],
    [`ip:${ip}`, POLICY.loginMaxPerIp],
  ];
}

export async function isLimited(db: D1Database, keys: [string, number][], now: number): Promise<boolean> {
  const { results } = await db
    .prepare("SELECT key, window_start, failures FROM login_limit WHERE key IN (?, ?)")
    .bind(keys[0]![0], keys[1]![0])
    .all<{ key: string; window_start: number; failures: number }>();
  return results.some((r) => {
    const max = keys.find(([k]) => k === r.key)![1];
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

// Admin API: Authorization: Bearer <ADMIN_TOKEN>. Off (404) when the secret is unset.
export const requireAdmin: MiddlewareHandler<App> = async (c, next) => {
  const cfg = c.get("cfg");
  if (!cfg.adminToken) return c.json({ error: "not found" }, 404);
  const ip = ipOf(c);
  const now = Date.now();
  const keys: [string, number][] = [
    [`admin:${ip}`, POLICY.adminMaxPerIp],
    [`ip:${ip}`, POLICY.loginMaxPerIp],
  ];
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
  await next();
};

export async function newSession(c: C, accountId: string, now: number) {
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
export async function overLimit(c: C, key: string, max: number): Promise<boolean> {
  const now = Date.now();
  // One round trip: count this request and read the count back.
  const w = POLICY.loginWindowMs;
  const r = await c.env.DB.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       failures = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE failures + 1 END,
       window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END
     RETURNING failures`,
  )
    .bind(key, now, w)
    .first<{ failures: number }>();
  return (r?.failures ?? 0) > max;
}

/** The 401 every authenticated route answers when the caller is not signed in. */
export const unauthorized = (c: Context, headers?: Record<string, string>) => c.json({ error: "unauthorized" }, 401, headers);
