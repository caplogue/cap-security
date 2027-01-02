// Shared by the route files: the app's types, request helpers, rate limits and auth middleware.
import { type Context, type MiddlewareHandler } from "hono";
import { fromB64url, ID_RE, toB64url, utf8 } from "@cap/core/encoding";
import { isKdfOnLadder, type KdfParams } from "@cap/core/params";
import { ADMIN_SCOPES, type AdminKey, type AdminScope, type Config, type Env, POLICY } from "./config.ts";
import { checkAccessJwt } from "./access.ts";
import { constantTimeEqual, matchesAuth, randomToken, sha256Hex } from "./util.ts";
import { auditKey, sealAudit } from "./auditchain.ts";
import { d1Store, forwardAudit, watchCfg } from "./logwatch.ts";
import { noteSignIn } from "./notify.ts";
import { checkProof, parseSessionJwk, PROOF_HEADER, type SessionJwk } from "@cap/core/proof";

export interface Session {
  tokenHash: string;
  accountId: string;
  /** signed in under REQUIRE_SECOND_FACTOR with no second step yet: may only set one up */
  enrollOnly?: boolean;
  /** a service account's (or machine key's) session */
  service?: boolean;
  /** bound to the device's key (監査 T-59) */
  bound?: boolean;
}

export type App = { Bindings: Env; Variables: { cfg: Config; session: Session; audited?: boolean; ended?: boolean; admin?: { name: string; scope: readonly AdminScope[] } } };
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
    `SELECT s.account_id, s.created_at, s.last_seen_at, s.pub_jwk, s.bound, s.keep, s.enroll_only, a.disabled_at, a.email_verified_at,
       a.service_owner, a.service_expires_at, o.disabled_at AS owner_disabled, o.id AS owner_id
     FROM session s JOIN account a ON a.id = s.account_id LEFT JOIN account o ON o.id = a.service_owner WHERE s.token_hash = ?`,
  )
    .bind(tokenHash)
    .first<{
      account_id: string; created_at: number; last_seen_at: number; pub_jwk: string | null; bound: number; keep: number; enroll_only: number;
      disabled_at: number | null; email_verified_at: number | null;
      service_owner: string | null; service_expires_at: number | null; owner_disabled: number | null; owner_id: string | null;
    }>();
  const now = Date.now();
  if (!row) {
    if (await wasSession(c, tokenHash)) c.set("ended", true);
    return unauthorized(c);
  }
  // 監査 T-59: a bound session answers only requests signed by the device that signed in
  if (row.bound === 1) {
    const why = await proofOf(c, row.pub_jwk, now);
    // server_time: a client whose clock is off corrects by it and signs again (packages/core/src/client.ts)
    if (why !== "ok") return c.json({ error: why === "stale" ? "proof expired" : "proof required", server_time: now }, 401, { "www-authenticate": 'CapProof error="invalid_proof"' });
  } else if (c.get("cfg").sessionBinding === "required") {
    return c.json({ error: "session not bound" }, 401);
  }
  // a service account (v1.1) ends with its owner, its lifetime, or its owner being turned off
  const service = row.service_owner !== null;
  if (service && (!row.owner_id || row.owner_disabled !== null || (row.service_expires_at !== null && row.service_expires_at <= now))) {
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash).run();
    c.set("ended", true);
    return c.json({ error: "service account expired" }, 401);
  }
  // turned off by the company's directory (SCIM): the session is over
  if (row.disabled_at !== null) {
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash).run();
    return c.json({ error: "account disabled" }, 403);
  }
  // #5169: a kept session lives longer, and only one that answers to its device's key can be kept
  const life = lifeOf(row.bound === 1 && row.keep === 1);
  if (now - row.created_at > life.absolute || now - row.last_seen_at > life.idle) {
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash).run();
    c.set("ended", true);
    return c.json({ error: "session expired" }, 401);
  }
  if (now - row.last_seen_at > POLICY.sessionTouchMs) {
    await c.env.DB.prepare("UPDATE session SET last_seen_at = ? WHERE token_hash = ?").bind(now, tokenHash).run();
  }
  // an address not yet proven (open sign-up with EMAIL_VERIFY=1): keeping items only
  if (row.email_verified_at === null && needsVerified(c.req.method, c.req.path)) {
    return c.json({ error: "email not verified" }, 403);
  }
  const kind = { accountId: row.account_id, enrollOnly: row.enroll_only === 1, service };
  const refused = await refusedFor(c, kind, c.req.method, c.req.path);
  // ASVS V6.3.3: signed in with the password alone under REQUIRE_SECOND_FACTOR: setting up a second step only
  if (refused === "enroll") return c.json({ error: "second factor setup required" }, 403);
  if (refused === "service") {
    await audit(c, row.account_id, "service_denied");
    return c.json({ error: "not allowed for a service account" }, 403);
  }
  c.set("session", { tokenHash, accountId: row.account_id, enrollOnly: kind.enrollOnly, service, bound: row.bound === 1 });
  await next();
};

/**
 * #5601: was this token a session until lately (session_ended, migration 0087: the hash of every session row that
 * went away, kept 7 days, no account in it)? Then its 401 is a device whose sign-in has ended, not a guess, and is
 * counted under "<route>#ended". The caller gets the same 401 either way. Until the migration is on the database
 * the table is missing: then false (counted as before).
 */
async function wasSession(c: C, tokenHash: string): Promise<boolean> {
  try {
    return !!(await c.env.DB.prepare("SELECT 1 AS x FROM session_ended WHERE token_hash = ?").bind(tokenHash).first());
  } catch {
    return false;
  }
}

/** How long a session lives: the usual, or kept by its device (#5169). */
export const lifeOf = (keep: boolean) =>
  keep ? { idle: POLICY.keepIdleMs, absolute: POLICY.keepAbsoluteMs } : { idle: POLICY.sessionIdleMs, absolute: POLICY.sessionAbsoluteMs };

/** The kind of a session, for refusedFor: whose it is, whether it may only set up a second step, whether it is a service account's. */
export type SessionKind = { accountId: string; enrollOnly: boolean; service: boolean };
/**
 * What the kind of session rules out for a route (requireSession asks this for every request; #3352: src/first.ts
 * asks it for the reads it puts into a sign-in's answer, so those are let through or not by the same rule):
 * "enroll" = an enroll-only session outside ENROLL_PATHS, "service" = a service account (or machine key) outside
 * its paths, null = allowed.
 */
export async function refusedFor(c: C, s: SessionKind, method: string, path: string): Promise<"enroll" | "service" | null> {
  if (s.enrollOnly && !enrollAllowed(method, path)) return "enroll";
  if (s.service && !((await serviceKindOf(c, s.accountId)) === "machine" ? machineAllowed : serviceAllowed)(method, path)) return "service";
  return null;
}

/** The caller's country: "onion" through the relay, else Cloudflare's cf-ipcountry (two letters, XX / T1 as given), or null. */
export const countryOf = (c: C): string | null => {
  if (viaRelay(c)) return ONION_IP;
  const v = (c.req.header("cf-ipcountry") ?? "").trim().toUpperCase();
  return /^[A-Z0-9]{2}$/.test(v) ? v : null;
};
export const uaOf = (c: C) => (c.req.header("user-agent") ?? "").slice(0, 200);

/**
 * Where a session signed in: country and User-Agent. Until migration 0051 is on the database the column is missing:
 * then only the User-Agent (so a deploy that goes out before the migration does not turn every call into a 500).
 */
async function sessionPlace(c: C, tokenHash: string): Promise<{ country: string | null; ua: string }> {
  try {
    const r = await c.env.DB.prepare("SELECT country, ua FROM session WHERE token_hash = ?").bind(tokenHash).first<{ country: string | null; ua: string | null }>();
    return { country: r?.country ?? null, ua: r?.ua ?? "" };
  } catch {
    const r = await c.env.DB.prepare("SELECT ua FROM session WHERE token_hash = ?").bind(tokenHash).first<{ ua: string | null }>();
    return { country: null, ua: r?.ua ?? "" };
  }
}

/** Header that carries the master password's auth key (base64url, 32 bytes) when stepUp asks for it. */
export const REAUTH_HEADER = "x-cap-reauth";

/**
 * ASVS V8.2.4 (#1483): adaptive step-up on a sensitive call. When the request comes from another country than the
 * session signed in from (both known), or with another User-Agent, the master password is asked for again: the
 * auth key in x-cap-reauth. Without it 403 "reauth required" (the client asks for the password and sends again);
 * a wrong one 403 "invalid credentials" and counted like a failed sign-in. A right one moves the session to the new
 * country and User-Agent, so the next calls from there pass. Same place and device: null (allowed) with no question.
 * Calls that always ask for the password (passkeys, security keys, TOTP, backup codes, MCP token, service account
 * create, password change, account delete) do not use this: they already step up every time.
 */
export async function stepUp(c: C, kind: string): Promise<Response | null> {
  const s = c.get("session");
  const country = countryOf(c);
  const ua = uaOf(c);
  const at = await sessionPlace(c, s.tokenHash);
  const moved = (!!at.country && !!country && at.country !== country) || at.ua !== ua;
  if (!moved) return null;
  const raw = c.req.header(REAUTH_HEADER);
  if (raw === undefined) {
    await audit(c, s.accountId, "step_up_required");
    return c.json({ error: "reauth required", reason: "context changed" }, 403);
  }
  // one budget per account: a stolen token cannot try passwords here faster than at sign-in
  const keys: [string, number][] = [[`reauth:${s.accountId}`, POLICY.loginMaxPerEmailIp]];
  const now = Date.now();
  const wait = await claimAttempt(c, keys, now);
  if (wait > 0) return tooManyAttempts(c, wait);
  const ak = /^[A-Za-z0-9_-]{43}$/.test(raw) ? fromB64url(raw) : null;
  const row = ak ? await c.env.DB.prepare("SELECT auth_hash, pepper_ver FROM account WHERE id = ?").bind(s.accountId).first<{ auth_hash: string; pepper_ver: number }>() : null;
  if (!ak || !row || !(await matchesAuth(c.get("cfg"), ak, row.auth_hash, row.pepper_ver))) {
    await failAttempt(c, keys, now);
    await audit(c, s.accountId, `${kind}_fail`);
    return c.json({ error: "invalid credentials" }, 403);
  }
  ak.fill(0);
  await c.env.DB.prepare("UPDATE session SET country = COALESCE(?, country), ua = ? WHERE token_hash = ?").bind(country, ua, s.tokenHash).run()
    .catch(() => c.env.DB.prepare("UPDATE session SET ua = ? WHERE token_hash = ?").bind(ua, s.tokenHash).run());
  await audit(c, s.accountId, "step_up");
  return null;
}

/**
 * What a service account's session (v1.1) may do: list its vaults, read and write their items
 * (with history, the trash, the signed manifest and attachments), and sign out. Nothing that changes
 * vaults, members, the account or any setting.
 */
const SERVICE_PATHS: [string, RegExp][] = [
  ["GET", /^\/api\/vaults$/],
  ["GET", /^\/api\/sync$/],
  ["PUT", /^\/api\/items\/[A-Za-z0-9_-]+$/],
  ["DELETE", /^\/api\/items\/[A-Za-z0-9_-]+$/],
  ["GET", /^\/api\/items\/[A-Za-z0-9_-]+\/history$/],
  ["POST", /^\/api\/items\/[A-Za-z0-9_-]+\/(trash|restore)$/],
  ["PUT", /^\/api\/manifest$/],
  ["GET", /^\/api\/attachments\/[A-Za-z0-9_-]+$/],
  ["PUT", /^\/api\/attachments\/[A-Za-z0-9_-]+$/],
  ["DELETE", /^\/api\/attachments\/[A-Za-z0-9_-]+$/],
  ["POST", /^\/api\/logout$/],
];
export const serviceAllowed = (method: string, path: string): boolean => SERVICE_PATHS.some(([m, re]) => m === method && re.test(path));

/**
 * A service account's kind (#1628): "machine" or null. Asked only for service sessions, so a person's request
 * costs nothing more. Until migration 0054 is on the database the column is missing: then no machine key can
 * exist, and the answer is null (a deploy before the migration does not break service accounts).
 */
export async function serviceKindOf(c: C, accountId: string): Promise<string | null> {
  try {
    const r = await c.env.DB.prepare("SELECT service_kind FROM account WHERE id = ?").bind(accountId).first<{ service_kind: string | null }>();
    return r?.service_kind ?? null;
  } catch (e) {
    if (/no such column|has no column/i.test(String(e))) return null;
    throw e;
  }
}

/**
 * What a machine key's session (#1628, service_kind 'machine') may do: read its one vault and sign out.
 * Every write is refused here, before any route runs, whatever role its membership says.
 */
const MACHINE_PATHS: [string, RegExp][] = [
  ["GET", /^\/api\/vaults$/],
  ["GET", /^\/api\/sync$/],
  ["GET", /^\/api\/attachments\/[A-Za-z0-9_-]+$/],
  ["POST", /^\/api\/logout$/],
];
export const machineAllowed = (method: string, path: string): boolean => MACHINE_PATHS.some(([m, re]) => m === method && re.test(path));

/**
 * What an enroll-only session (REQUIRE_SECOND_FACTOR, ASVS V6.3.3) may do: see and add a security key, set up
 * the authenticator app, get backup codes, read its own account row, sign out. Nothing in the vault.
 */
const ENROLL_PATHS: [string, string][] = [
  ["GET", "/api/account"],
  ["GET", "/api/second-factor"],
  ["GET", "/api/security-keys"],
  ["POST", "/api/security-keys/options"],
  ["POST", "/api/security-keys"],
  ["POST", "/api/totp/setup"],
  ["POST", "/api/totp/enable"],
  ["POST", "/api/backup-codes"],
  ["POST", "/api/logout"],
];
export const enrollAllowed = (method: string, path: string) => ENROLL_PATHS.some(([m, p]) => m === method && p === path);

/** Checks x-cap-proof of this request against the session's public key (監査 T-59). */
async function proofOf(c: C, pubJwk: string | null, now: number): Promise<"ok" | "missing" | "stale" | "bad"> {
  let jwk: SessionJwk | null = null;
  try {
    jwk = parseSessionJwk(JSON.parse(pubJwk ?? "null"));
  } catch {}
  if (!jwk) return "bad";
  const u = new URL(c.req.url);
  const body = c.req.method === "GET" || c.req.method === "HEAD" ? null : await c.req.raw.clone().arrayBuffer();
  return checkProof(jwk, c.req.header(PROOF_HEADER), c.req.method, u.pathname + u.search, body, now);
}

/**
 * The `session_key` of a sign-in request (監査 T-59): the public key as kept (JSON), null when none was sent,
 * or a 400 response when it is malformed or SESSION_BINDING=required and none was sent.
 */
export async function sessionKeyOf(c: C): Promise<string | null | Response> {
  const b = await json(c);
  if (b?.session_key === undefined || b?.session_key === null) {
    return c.get("cfg").sessionBinding === "required" ? c.json({ error: "session key required" }, 400) : null;
  }
  const jwk = parseSessionJwk(b.session_key);
  return jwk ? JSON.stringify(jwk) : c.json({ error: "invalid session key" }, 400);
}

/** Paths an account whose address is not proven may not change (any method but GET). */
export const NEEDS_VERIFIED = ["/api/aliases", "/api/vaults", "/api/emergency", "/api/family", "/api/domains", "/api/billing", "/api/contacts"];
export const needsVerified = (method: string, path: string) =>
  method !== "GET" && NEEDS_VERIFIED.some((p) => path === p || path.startsWith(p + "/"));

// ---------- helpers ----------

/** Every request that came through the onion relay is this one client (the relay's own address is never kept). */
export const ONION_IP = "onion";
/** Per-address limits of that one client are this many times higher: all Tor users share it. Per-email limits are not raised. */
export const ONION_LIMIT_FACTOR = 10;

/** The client-certificate part of request.cf when the TLS connection showed one (Cloudflare API Shield mTLS). */
export interface TlsClientAuth {
  certPresented?: string;
  certVerified?: string;
  certRevoked?: string;
  certFingerprintSHA256?: string;
  certNotAfter?: string;
}

/** ONION_RELAY_CERT: the SHA-256 fingerprints (hex, comma separated) of the relay's client certificates. */
export const relayCertPins = (v: string | undefined): string[] =>
  (v ?? "")
    .split(",")
    .map((x) => x.trim().toLowerCase().replace(/:/g, ""))
    .filter(Boolean);

/**
 * Pure: whether the TLS connection was made with one of the pinned relay certificates (ASVS V12.3.5, #1487).
 * Cloudflare checks the chain to the zone's client CA (certVerified SUCCESS) and revocation; the pin then says it is
 * the relay's own certificate, not any other one issued under the same zone. The proof is the TLS handshake itself,
 * so a copied header or a replayed request without the private key does not pass.
 */
export function relayCertOk(auth: TlsClientAuth | undefined, pins: readonly string[]): boolean {
  if (!auth || !pins.length) return false;
  if (auth.certPresented !== "1" || auth.certVerified !== "SUCCESS" || auth.certRevoked === "1") return false;
  const fp = (auth.certFingerprintSHA256 ?? "").toLowerCase();
  let hit = false;
  for (const p of pins) if (p.length === fp.length && constantTimeEqual(p, fp)) hit = true;
  return hit;
}

/**
 * True when the onion relay sent it. With ONION_RELAY_CERT set (the relay's client certificate, docs/onion.md): the
 * connection must carry that certificate AND the header x-cap-relay must equal the secret ONION_RELAY_KEY; the header
 * alone is then just the caller's own address. Without ONION_RELAY_CERT: the header alone, as before (a fixed shared
 * key, not enough for ASVS V12.3.5 L3; kept only until the certificate is in place).
 */
export function viaRelay(c: Context<App>): boolean {
  const key = c.env.ONION_RELAY_KEY ?? "";
  const given = c.req.header("x-cap-relay");
  if (!(key.length >= 32 && given !== undefined && constantTimeEqual(given, key))) return false;
  const pins = relayCertPins(c.env.ONION_RELAY_CERT);
  if (!pins.length) return true;
  const cf = (c.req.raw as Request & { cf?: { tlsClientAuth?: TlsClientAuth } }).cf;
  return relayCertOk(cf?.tlsClientAuth, pins);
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

/**
 * #5728 (EU CRA Annex I (2)(l)): a person may turn the audit log of their own account off (account.audit_off = 1,
 * Security > Signed-in devices). These kinds are still written for them, as docs/LOGGING.md "When a person turns
 * the audit log off" says: every failure and refusal (what stops guessing and abuse), payments, the operator's
 * actions, recovery, the switch itself, and what other people rely on (sharing, groups, loans, emergency access,
 * service accounts, SSO and SCIM).
 */
export const AUDIT_ALWAYS =
  /(_fail|_refused|_denied|_mismatch|_expired|_disabled)$|^(input_rejected|auth_rejected|access_denied|rate_limited|step_up_required|notice_fail|account_delete|session_limit_end)$|^(audit_|admin_|billing_|store_|crypto_|promo_|plan_|domain_|wp_|pro_site_|register|recovery_|emergency_|vault_|family_|loan_|service_|machine_|scim_|sso_|invite_|support_)/;
export const auditAlways = (kind: string) => AUDIT_ALWAYS.test(kind);

/** The audit row as a statement, for a batch (#3351). After the batch went through: audited(c). */
export const auditStatement = (c: C, accountId: string | null, kind: string): D1PreparedStatement =>
  accountId === null || auditAlways(kind)
    ? c.env.DB.prepare("INSERT INTO audit (account_id, at, kind, ip) VALUES (?, ?, ?, ?)").bind(accountId, Date.now(), kind, ipOf(c))
    : // nothing is written when the account turned its audit log off (#5728)
      c.env.DB.prepare("INSERT INTO audit (account_id, at, kind, ip) SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM account WHERE id = ?1 AND audit_off = 1)").bind(
        accountId,
        Date.now(),
        kind,
        ipOf(c),
      );
/** What audit() does after its row is written. */
export function audited(c: C) {
  c.set("audited", true);
  sealSoon(c);
  watchSoon(c);
}
export async function audit(c: C, accountId: string | null, kind: string) {
  const r = await auditStatement(c, accountId, kind).run();
  audited(c);
  return r;
}

/** The counts at which auditCounted writes a row: the first, the 10th, the 100th, … of one key in one window. */
export const isCountMark = (n: number) => n === 1 || (n >= 10 && /^10*$/.test(String(n)));

/**
 * ASVS V16.3.x (#1499): an event that can come in floods (a refused request, a read of the vault) written to the
 * audit log by count: the 1st, 10th, 100th, … time one key sees it within `windowMs` (counter row `log:<kind>:<key>`
 * of login_limit, removed after a day like the others). A flood then costs a few rows, never one per request, and
 * the number of rows still tells how many there were (1, 10, 100, …). Returns the count.
 */
export async function auditCounted(c: C, accountId: string | null, kind: string, key: string, windowMs: number = POLICY.loginWindowMs): Promise<number> {
  const now = Date.now();
  const r = await c.env.DB.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       failures = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE failures + 1 END,
       window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END
     RETURNING failures`,
  )
    .bind(`log:${kind}:${key}`, now, windowMs)
    .first<{ failures: number }>();
  const n = r?.failures ?? 1;
  if (isCountMark(n)) await audit(c, accountId, kind);
  return n;
}

/** Refused requests by status (ASVS V16.3.3: attempts to get past input validation, anti-automation and access control). */
export const REFUSED_KIND: Readonly<Record<number, string>> = {
  400: "input_rejected",
  413: "input_rejected",
  415: "input_rejected",
  422: "input_rejected",
  401: "auth_rejected",
  403: "access_denied",
  429: "rate_limited",
};

/** Reads that return vault contents (ASVS V16.3.2 L3: access to sensitive data, without the data). Method + path pattern. */
export const SENSITIVE_READS: readonly (readonly [string, RegExp])[] = [
  ["GET", /^\/api\/sync$/],
  ["GET", /^\/api\/items\/[^/]+\/history$/],
  ["GET", /^\/api\/attachments\/[^/]+$/],
  ["GET", /^\/api\/emergency$/],
];

/** The path with ids and other long segments made one shape, so one route is one counter. */
export const routeShape = (path: string) => path.replace(/\/[^/]{16,}/g, "/:id").slice(0, 80);

/** The route of a refusal as refused_hour keeps it (#3369): routeShape, and a segment with an address or an email in it folded too. */
export const refusedRoute = (path: string) =>
  routeShape(path)
    .split("/")
    .map((s) => (/@|%40|^\d{1,3}(\.\d{1,3}){3}$|:.*:/.test(s) && s !== ":id" ? ":id" : s))
    .join("/");

/** The hour of refused_hour. */
export const hourOf = (ms: number) => Math.floor(ms / 3_600_000);

/**
 * The production run-throughs (apps/web/test/prod-lib.mjs, prod-check.mjs) send this header so their own refusals are
 * not counted into refused_hour (#3369). Its value is selftestMark(<SHA-256 of a test- key of ADMIN_TOKENS>): the run
 * holds the key, the server only the hash, and the mark is no admin key (it opens nothing, it only keeps a count out).
 */
export const SELFTEST_HEADER = "x-cap-selftest";
export const selftestMark = (keyHash: string) => sha256Hex(utf8(`cap-selftest:${keyHash}`));
async function isSelftest(c: C): Promise<boolean> {
  const given = c.req.header(SELFTEST_HEADER) ?? "";
  if (!/^[0-9a-f]{64}$/.test(given)) return false;
  const now = Date.now();
  let hit = false;
  for (const k of c.get("cfg")?.adminTokens ?? []) {
    if (!k.name.startsWith("test-") || k.expires <= now) continue;
    if (constantTimeEqual(given, await selftestMark(k.hash))) hit = true;
  }
  return hit;
}

/**
 * #5489: the route a 401 of /mcp without any Authorization header is counted under. MCP directories and checkers
 * (listed in the MCP Registry 2026-12-31) POST /mcp with no key to read the OAuth challenge, 30–48 an hour; no
 * secret is tried, so it is no guessing. A 401 with a key that was wrong stays on "/mcp".
 */
export const MCP_NO_KEY_ROUTE = "/mcp#nokey";
/**
 * #5601: what a route of refused_hour ends with when the 401 was for a session that had ended (expired just now, or
 * found in session_ended): an open page or app of a real device, one 401 each time it is opened, and no secret is
 * being guessed. A token that never was a session, a failed device proof and every 403 stay on the route itself.
 */
export const ENDED_SUFFIX = "#ended";
/** The route of refused_hour for a refusal of `status` on `path`, given whether an Authorization header came. */
export const refusedRouteOf = (status: number, path: string, hasAuth: boolean) => {
  const r = refusedRoute(path);
  return status === 401 && r === "/mcp" && !hasAuth ? MCP_NO_KEY_ROUTE : r;
};

/** One more refusal of `status` on `path` in this hour (#3369). */
async function countRefused(c: C, status: number, path: string) {
  if (await isSelftest(c)) return;
  await c.env.DB.prepare("INSERT INTO refused_hour (hour, status, route, n) VALUES (?1, ?2, ?3, 1) ON CONFLICT(hour, status, route) DO UPDATE SET n = n + 1")
    .bind(hourOf(Date.now()), status, refusedRouteOf(status, path, !!c.req.header("authorization")) + (status === 401 && c.get("ended") ? ENDED_SUFFIX : ""))
    .run();
}

/**
 * Middleware on /api/* and /mcp (ASVS V16.3.1–V16.3.3, #1499), after the handler: a refused request is counted by
 * kind (REFUSED_KIND) per caller address and route; a successful sensitive read (SENSITIVE_READS) per account and
 * route, in a 15-minute window. Rows by auditCounted (1st, 10th, 100th, …). A refusal the route already wrote its own
 * row for (login_fail, admin_auth_fail, vault_denied, mcp_auth_fail, …) is not counted twice. A failure here never
 * changes the answer.
 */
export const securityEvents: MiddlewareHandler<App> = async (c, next) => {
  await next();
  const status = c.res.status;
  const path = c.req.path;
  const accountId = c.get("session")?.accountId ?? null;
  let p: Promise<unknown> | null = null;
  const kind = REFUSED_KIND[status];
  if (kind && !c.get("audited")) p = auditCounted(c, accountId, kind, `${ipOf(c)}|${c.req.method} ${routeShape(path)}`);
  else if (status >= 200 && status < 300 && accountId && SENSITIVE_READS.some(([m, re]) => m === c.req.method && re.test(path)))
    p = auditCounted(c, accountId, "data_read", `${accountId}|${routeShape(path)}`);
  // #3369: every 401 and 403, whoever wrote its audit row, into the hourly count per route
  if (status === 401 || status === 403) {
    const r = countRefused(c, status, path);
    p = p ? Promise.all([p, r]) : r;
  }
  if (!p) return;
  const q = p.catch((e) => console.error("security event", String((e as Error).message).slice(0, 200)));
  try {
    c.executionCtx.waitUntil(q);
  } catch {
    await q; // no execution context (a test calling app.fetch directly)
  }
};

/** With LOGWATCH_KEY: forward the new audit rows to the log watch after the response (src/logwatch.ts). Writing the row never waits for it. */
export function watchSoon(c: C) {
  const cfg = watchCfg(c.env);
  if (!cfg) return;
  const country = String((c.req.raw as { cf?: { country?: unknown } }).cf?.country ?? "").toUpperCase() || null;
  const p = forwardAudit(d1Store(c.env.DB), cfg, { here: { ip: ipOf(c), country, now: Date.now() } }).then((r) => {
    if (r.failed) console.error("logwatch forward", r.failed);
  });
  try {
    c.executionCtx.waitUntil(p);
  } catch {
    // no execution context (not in a Worker request): the promise runs on its own
  }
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
// 監査 T-07: plus one key per email across every address (`e:<sha256>`, no "|ip"), the same through the
// onion relay. It does not lock for the window; the 10th failure sets a wait of 1 min, the 20th 5 min, the 30th
// and every one after it 15 min (POLICY.loginEmailSteps), kept as the row `ew:<sha256>` of login_limit
// (window_start = when the wait began, failures = the wait in seconds; the table keeps its shape).
export async function loginKeys(email: string, ip: string): Promise<[string, number][]> {
  const h = await sha256Hex(utf8(email));
  return [...withIpKey(ip, [`e:${h}|${ip}`, POLICY.loginMaxPerEmailIp]), [`e:${h}`, POLICY.loginMaxPerEmail]];
}

/** The per-email key of loginKeys ("e:<hash>" with no address), or null. */
const emailKeyOf = (keys: [string, number][]) => keys.find(([k]) => /^e:[0-9a-f]{64}$/.test(k))?.[0] ?? null;
const waitKeyOf = (emailKey: string) => `ew:${emailKey.slice(2)}`;

/** The wait after the n-th failure of one email in the window (0 = none). */
export const emailWaitMs = (failures: number) => {
  const [top, topWait] = POLICY.loginEmailSteps[0]!;
  if (failures >= top) return topWait; // from the max on, every failure waits the longest
  return POLICY.loginEmailSteps.find(([n]) => failures === n)?.[1] ?? 0;
};

/**
 * Seconds until the next try is allowed (0 = now). A key over its max waits for the end of its window; the
 * per-email key never locks by its count, only by the wait its last failure set.
 */
export async function limitWait(db: D1Database, keys: [string, number][], now: number): Promise<number> {
  const ek = emailKeyOf(keys);
  const all = ek ? [...keys.map(([k]) => k), waitKeyOf(ek)] : keys.map(([k]) => k);
  const { results } = await db
    .prepare(`SELECT key, window_start, failures FROM login_limit WHERE key IN (${all.map(() => "?").join(", ")})`)
    .bind(...all)
    .all<{ key: string; window_start: number; failures: number }>();
  let until = 0;
  for (const r of results) {
    if (ek && r.key === waitKeyOf(ek)) { until = Math.max(until, r.window_start + r.failures * 1000); continue; }
    if (r.key === ek) continue;
    const max = limitFor(r.key, keys.find(([k]) => k === r.key)![1]);
    if (now - r.window_start < POLICY.loginWindowMs && r.failures >= max) until = Math.max(until, r.window_start + POLICY.loginWindowMs);
  }
  return until > now ? Math.ceil((until - now) / 1000) : 0;
}

export async function isLimited(db: D1Database, keys: [string, number][], now: number): Promise<boolean> {
  return (await limitWait(db, keys, now)) > 0;
}

/** The 429 of a sign-in that has to wait: `retry_after` (seconds) in the body and the Retry-After header. */
export const tooManyAttempts = (c: Context, retryAfter: number): Response =>
  c.json({ error: "too many attempts", retry_after: retryAfter }, 429, { "retry-after": String(retryAfter) });

const COUNT_SQL = `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET
       failures = CASE WHEN ?2 - window_start >= ?3 THEN 1 ELSE failures + 1 END,
       window_start = CASE WHEN ?2 - window_start >= ?3 THEN ?2 ELSE window_start END`;

/** Counts one failure under every key (no claim before it: see claimAttempt for the credential checks). */
export async function recordFailure(db: D1Database, keys: [string, number][], now: number) {
  const stmt = db.prepare(COUNT_SQL);
  const res = await db.batch(keys.map(([k]) => stmt.bind(k, now, POLICY.loginWindowMs)));
  const ek = emailKeyOf(keys);
  if (ek) {
    const row = await db.prepare("SELECT failures FROM login_limit WHERE key = ?").bind(ek).first<{ failures: number }>();
    await setEmailWait(db, ek, row?.failures ?? 0, now);
  }
  return res;
}

/** After the n-th failure of one email: the wait it sets (POLICY.loginEmailSteps), if any. */
async function setEmailWait(db: D1Database, ek: string, failures: number, now: number) {
  const wait = emailWaitMs(failures);
  if (!wait) return;
  await db.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, ?3)
     ON CONFLICT(key) DO UPDATE SET window_start = ?2, failures = ?3`,
  ).bind(waitKeyOf(ek), now, Math.ceil(wait / 1000)).run();
}

// ---------- ASVS V15.4.2 (#1497): count first, then check ----------
// Reading the count (limitWait) and writing the failure (recordFailure) are two steps: N parallel guesses all
// read "under the max" before any of them is written, so they all get checked. claimAttempt counts the try as
// a failure up front, in one atomic UPSERT … RETURNING per key, and refuses it when that took a key over its
// max: at most `max` tries are ever checked at once. The verdict then settles the claim:
//   - failAttempt: it was a failure: the count stays (and the per-email wait step is set from this try's own count)
//   - anything else (the credential was right, a different error, an exception): releaseAttempts, run by the
//     middleware in index.ts after every request, takes the try back off the count.

type Claim = { keys: [string, number][]; rows: Map<string, { window_start: number; failures: number }>; failed: boolean };
const claims = new WeakMap<object, Claim[]>();

/**
 * Seconds to wait (0 = go ahead and check the credential). On 0 this try is already counted as a failure until
 * failAttempt keeps it or releaseAttempts takes it back.
 */
export async function claimAttempt(c: Context, keys: [string, number][], now: number): Promise<number> {
  return (await claimAttemptWith(c, keys, now, [])).wait;
}

/**
 * #3351: claimAttempt, with `more` statements sent in the same round trip, after the counting ones (what the
 * check needs next and would be read anyway, like the account's row: reads only). Their results come back in
 * `more` when wait is 0. When the try has to wait before it is counted, they are not run at all.
 */
export async function claimAttemptWith(c: Context, keys: [string, number][], now: number, more: D1PreparedStatement[]): Promise<{ wait: number; more: D1Result[] }> {
  const db = (c.env as Env).DB;
  const wait = await limitWait(db, keys, now);
  if (wait > 0) return { wait, more: [] };
  const stmt = db.prepare(`${COUNT_SQL} RETURNING key, window_start, failures`);
  const all = await db.batch([...keys.map(([k]) => stmt.bind(k, now, POLICY.loginWindowMs)), ...more]);
  const res = all.slice(0, keys.length) as unknown as D1Result<{ key: string; window_start: number; failures: number }>[];
  const rows = new Map<string, { window_start: number; failures: number }>();
  keys.forEach(([k], i) => {
    const r = res[i]?.results?.[0];
    if (r) rows.set(k, { window_start: r.window_start, failures: r.failures });
  });
  const claim: Claim = { keys, rows, failed: false };
  const ek = emailKeyOf(keys);
  // the per-email key never locks by its count (limitWait); every other key: over its max, refused now
  const over = keys.some(([k, max]) => k !== ek && (rows.get(k)?.failures ?? 0) > limitFor(k, max));
  if (over) {
    await release(db, claim);
    return { wait: Math.max(await limitWait(db, keys, now), 1), more: [] };
  }
  const list = claims.get(c) ?? [];
  list.push(claim);
  claims.set(c, list);
  return { wait: 0, more: all.slice(keys.length) };
}

/** The claimed try failed: it stays counted. Without a claim for these keys, counts it as recordFailure does. */
export async function failAttempt(c: Context, keys: [string, number][], now: number) {
  const db = (c.env as Env).DB;
  const claim = claims.get(c)?.find((x) => !x.failed && x.keys === keys);
  if (!claim) return recordFailure(db, keys, now);
  claim.failed = true;
  const ek = emailKeyOf(keys);
  // this try's own place in the count (parallel tries each got a different one), so a step is never skipped
  if (ek) await setEmailWait(db, ek, claim.rows.get(ek)?.failures ?? 0, now);
}

const releaseStatements = (db: D1Database, claim: Claim): D1PreparedStatement[] => {
  const stmt = db.prepare("UPDATE login_limit SET failures = failures - 1 WHERE key = ? AND window_start = ? AND failures > 0");
  return [...claim.rows].map(([k, r]) => stmt.bind(k, r.window_start));
};
async function release(db: D1Database, claim: Claim) {
  const binds = releaseStatements(db, claim);
  if (binds.length) await db.batch(binds);
}

/**
 * #3351: the credential was right and the caller writes its last statements in one batch: the statements that
 * take the claimed try back off the counts (what releaseAttempts would send after the request), to put at the
 * end of that batch. `settled()` is called once the batch went through: releaseAttempts then leaves this claim
 * alone. If the batch fails, nothing is settled and releaseAttempts takes the try back as before.
 */
export function releaseWith(c: Context, keys: [string, number][]): { statements: D1PreparedStatement[]; settled: () => void } {
  const claim = claims.get(c)?.find((x) => !x.failed && x.keys === keys);
  if (!claim) return { statements: [], settled: () => {} };
  return {
    statements: releaseStatements((c.env as Env).DB, claim),
    settled: () => {
      const list = claims.get(c);
      if (list) claims.set(c, list.filter((x) => x !== claim));
    },
  };
}

/** Takes every claim of this request that did not fail back off the counts (index.ts, after each request). */
export async function releaseAttempts(c: Context) {
  const list = claims.get(c);
  if (!list) return;
  claims.delete(c);
  const db = (c.env as Env).DB;
  for (const claim of list) if (!claim.failed) await release(db, claim).catch((e) => console.error("limit release", String((e as Error).message).slice(0, 200)));
}

/** An invite code as issued by POST /api/admin/invites: 256 bits, base64url. */
export const inviteCodeOf = (v: unknown): string | null => (typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v) ? v : null);

/** The name the all-scope ADMIN_TOKEN goes by in admin_approval (parentheses: not a valid ADMIN_TOKENS name). */
export const ADMIN_TOKEN_NAME = "(ADMIN_TOKEN)";

/** Told of every call that passed ADMIN_TOKEN (the edition's operator alert; none in the open edition). Set once by index.ts. */
let onAdmin: ((c: C) => void | Promise<void>) | undefined;
export const setAdminHook = (f: ((c: C) => void) | undefined) => {
  onAdmin = f;
};

/**
 * Admin API (監査 T-14): Authorization: Bearer <token>, where the token is ADMIN_TOKEN (every scope) or one of
 * ADMIN_TOKENS that lists `scope` and has not expired. Off (404) when neither is set. With ADMIN_ACCESS_AUD,
 * the Cloudflare Access assertion is checked first (403 without a good one). A wrong token is 401 and counted;
 * an expired one 401; a good token without the scope 403.
 */
export const requireAdmin = (scope: AdminScope | "any"): MiddlewareHandler<App> => async (c, next) => {
  const cfg = c.get("cfg");
  if (!cfg.adminToken && cfg.adminTokens.length === 0) return c.json({ error: "not found" }, 404);
  const ip = ipOf(c);
  const now = Date.now();
  // through the onion relay `admin:onion` is shared (raised ten times): the admin token is not random enough to count per guess
  const keys = withIpKey(ip, [`admin:${ip}`, POLICY.adminMaxPerIp]);
  if ((await claimAttempt(c, keys, now)) > 0) return c.json({ error: "too many attempts" }, 429);
  if (cfg.adminAccess) {
    const why = await checkAccessJwt(cfg.adminAccess, c.req.header("cf-access-jwt-assertion"), now);
    if (why) {
      await failAttempt(c, keys, now);
      console.warn("admin access refused:", why);
      await audit(c, null, "admin_access_fail");
      return c.json({ error: "forbidden" }, 403);
    }
  }
  const given = /^Bearer (\S{1,512})$/.exec(c.req.header("authorization") ?? "")?.[1] ?? "";
  // Compare fixed-length digests in constant time, so neither the content nor
  // the length of the token leaks through timing. Every candidate is compared (no early exit).
  const digest = await sha256Hex(utf8(given));
  const all = cfg.adminToken ? constantTimeEqual(digest, await sha256Hex(utf8(cfg.adminToken))) : false;
  let hit: AdminKey | null = null;
  for (const k of cfg.adminTokens) if (constantTimeEqual(digest, k.hash) && !hit) hit = k;
  if (!all && !hit) {
    await failAttempt(c, keys, now);
    await audit(c, null, "admin_auth_fail");
    return unauthorized(c);
  }
  if (!all && hit) {
    if (hit.expires <= now) {
      await audit(c, null, "admin_token_expired");
      return unauthorized(c);
    }
    if (scope !== "any" && !hit.scope.includes(scope)) {
      await audit(c, null, "admin_scope_denied");
      return c.json({ error: "forbidden" }, 403);
    }
  }
  // who called (src/approval.ts): the all-scope ADMIN_TOKEN has a name no ADMIN_TOKENS entry can have
  c.set("admin", all ? { name: ADMIN_TOKEN_NAME, scope: ADMIN_SCOPES } : { name: hit!.name, scope: hit!.scope });
  try {
    await onAdmin?.(c);
  } catch (e) {
    console.error("admin hook", String(e).slice(0, 200));
  }
  await next();
};

/** `pubJwk` (from sessionKeyOf): the device's public key; the session is then bound to it (監査 T-59). */
export async function newSession(c: C, accountId: string, now: number, pubJwk: string | null, enrollOnly = false) {
  await noteSignIn(c, accountId, now); // audit T-06: a new device mails the owner (before this session counts as known)
  const s = await sessionStatements(c, accountId, now, pubJwk, enrollOnly);
  await s.insert
    .run()
    // before migration 0051 (no country column): the row without it, so sign-in keeps working
    .catch(() => s.insertOld.run());
  const ended = await s.trim.run();
  if (ended.meta.changes) await audit(c, accountId, "session_limit_end");
  return s.answer;
}

/**
 * The statements of a new session and what the client is told (newSession runs them one by one; #3351: the
 * sign-in sends them in one batch with its other last statements, src/signin.ts).
 */
export async function sessionStatements(c: C, accountId: string, now: number, pubJwk: string | null, enrollOnly = false) {
  const token = toB64url(randomToken());
  const tokenHash = await sha256Hex(utf8(token));
  const cols = [tokenHash, accountId, now, now, ipOf(c), uaOf(c), pubJwk, pubJwk ? 1 : 0, enrollOnly ? 1 : 0];
  return {
    insert: c.env.DB.prepare("INSERT INTO session (token_hash, account_id, created_at, last_seen_at, ip, ua, pub_jwk, bound, enroll_only, country) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(
      ...cols,
      countryOf(c),
    ),
    insertOld: c.env.DB.prepare("INSERT INTO session (token_hash, account_id, created_at, last_seen_at, ip, ua, pub_jwk, bound, enroll_only) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(...cols),
    // ASVS V7.1.2: at most POLICY.maxSessions at once; past it the ones used least recently end (the new one is the newest)
    trim: c.env.DB.prepare(
      `DELETE FROM session WHERE account_id = ?1 AND token_hash NOT IN
       (SELECT token_hash FROM session WHERE account_id = ?1 ORDER BY last_seen_at DESC, created_at DESC LIMIT ?2)`,
    ).bind(accountId, POLICY.maxSessions),
    answer: { token, idle_timeout_ms: POLICY.sessionIdleMs, expires_at: now + POLICY.sessionAbsoluteMs, bound: !!pubJwk, server_time: now },
  };
}

/**
 * ASVS V7.2.4 (#1476): re-authentication (the master password again, at an unlock after a lock) gets a new
 * token and the one it replaces stops working. The new row keeps the device binding (the request was already
 * signed by that key), the enroll-only mark and the start time, so the absolute lifetime is not extended.
 * Both statements run in one batch. null when the old row is gone.
 */
export async function renewSession(c: C, tokenHash: string, now: number) {
  const token = toB64url(randomToken());
  const newHash = await sha256Hex(utf8(token));
  const [ins] = await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO session (token_hash, account_id, created_at, last_seen_at, ip, ua, pub_jwk, bound, enroll_only, keep)
       SELECT ?, account_id, created_at, ?, ?, ?, pub_jwk, bound, enroll_only, keep FROM session WHERE token_hash = ?`,
    ).bind(newHash, now, ipOf(c), (c.req.header("user-agent") ?? "").slice(0, 200), tokenHash),
    c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(tokenHash),
  ]);
  if (!ins?.meta.changes) return null;
  const row = await c.env.DB.prepare("SELECT created_at, bound, keep FROM session WHERE token_hash = ?").bind(newHash).first<{ created_at: number; bound: number; keep: number }>();
  if (!row) return null;
  const life = lifeOf(row.bound === 1 && row.keep === 1);
  return { token, idle_timeout_ms: life.idle, expires_at: row.created_at + life.absolute, bound: row.bound === 1, server_time: now };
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

/**
 * ASVS V2.4.2 (#1459): more than `max` sends of one kind by one account within POLICY.humanGapMs is not a
 * person at a form (a script or a stuck button); the caller answers 429.
 */
export const tooFast = (c: C, kind: string, accountId: string, max = 1): Promise<boolean> =>
  overLimit(c, `fast:${kind}:${accountId}`, max, POLICY.humanGapMs);

/** The 401 every authenticated route answers when the caller is not signed in. */
export const unauthorized = (c: Context, headers?: Record<string, string>) => c.json({ error: "unauthorized" }, 401, headers);
