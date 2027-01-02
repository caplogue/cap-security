// ---------- the audit log, forwarded to a log watch (#3723) ----------
// With the secret LOGWATCH_KEY set, audit rows are read in id order from a cursor (logwatch_cursor), renamed to the
// nine kinds the watch knows, and posted to LOGWATCH_URL (through out("logwatch"), src/outbound.ts) in batches of at most 100 after the response (and once
// more by the daily cron, for what a failed post left behind).
//
// What leaves the server for one row: the time, the renamed kind, the audit kind as the detail, the address the
// row already holds, the country Cloudflare saw (only for rows this very request wrote), and the account as an
// opaque id ("acct:<id>"; "ip:<address>" when the row has no account). Never an e-mail address, a name, a
// password, a key, a token, or anything from a vault: the audit table does not hold them and nothing else is read.
//
// Without LOGWATCH_KEY and LOGWATCH_URL nothing here runs: no query, no fetch (self-hosted servers). A post that fails, a watch that
// is down, a missing table: the audit row is already written and stays written; the cursor goes back so the next
// run sends the rows again.
import type { Env } from "./config.ts";
import { out } from "./outbound.ts";

export const LOGWATCH_BATCH = 100;
/** A run sends at most this many batches (the daily cron and the next request take the rest). */
export const LOGWATCH_MAX_BATCHES = 5;
/** Rows this old or newer, from the address of the current request, get that request's country. */
const SAME_REQUEST_MS = 60_000;

export type WatchKind = "login-fail" | "login-ok" | "role-change" | "admin-action" | "share-external" | "mfa-off" | "key-create" | "data-export";
export interface AuditRowOut {
  id: number;
  account_id: string | null;
  at: number;
  kind: string;
  ip: string | null;
}
export interface WatchEvent {
  at: number;
  kind: WatchKind;
  actor: string;
  ip?: string;
  country?: string;
  detail: string;
}

const EXACT: Record<string, WatchKind> = {
  // a sign-in that went through
  login: "login-ok",
  login_enroll_only: "login-ok",
  service_login: "login-ok",
  // a second step taken off the account
  totp_remove: "mfa-off",
  security_key_remove: "mfa-off",
  world_id_remove: "mfa-off",
  // who may do what
  vault_member_role: "role-change",
  role_changed: "role-change",
  // something opened to someone else
  vault_member_add: "share-external",
  vault_member_added: "share-external",
  emergency_add: "share-external",
  emergency_approve: "share-external",
  // a new credential for a machine
  mcp_token_create: "key-create",
  service_account_create: "key-create",
  // data taken out
  crypto_export: "data-export",
  // an operator's doing outside the admin_ names
  promo_create: "admin-action",
  promo_revoke: "admin-action",
  service_account_update: "admin-action",
  service_account_delete: "admin-action",
  recovery_reset: "admin-action",
};
/** Refused sign-ins whose audit kind does not end in _fail. */
const FAIL_EXACT = new Set(["login_limit", "login_disabled", "login_unverified", "login_spike", "service_login_disabled", "service_login_expired", "admin_token_expired"]);

/** The watch's kind for an audit kind, or null (the row is not sent). */
export function watchKind(kind: string): WatchKind | null {
  if (!/^[a-z0-9_]{1,64}$/.test(kind)) return null;
  if (/_test(_|$)/.test(kind)) return null; // the server's own checks
  if (EXACT[kind]) return EXACT[kind];
  if (FAIL_EXACT.has(kind)) return "login-fail";
  if (/^(login|service_login|admin_auth|admin_access|sso|recovery_second)(_[a-z0-9_]+)?_fail$/.test(kind)) return "login-fail";
  if (/(^|_)export(_|$)/.test(kind)) return "data-export";
  if (/^(admin|scim)_/.test(kind)) return "admin-action";
  return null;
}

/** One audit row as the watch's event, or null. `here` is the request that is running now (its address and country). */
export function toEvent(r: AuditRowOut, here?: { ip: string | null; country: string | null; now: number }): WatchEvent | null {
  const kind = watchKind(r.kind);
  if (!kind) return null;
  const ip = r.ip && r.ip !== "unknown" && r.ip.length <= 45 ? r.ip : null;
  const actor = r.account_id ? `acct:${r.account_id}` : ip ? `ip:${ip}` : "unknown";
  const ev: WatchEvent = { at: r.at, kind, actor: actor.slice(0, 120), detail: r.kind };
  if (ip) ev.ip = ip;
  if (here?.country && /^[A-Z]{2}$/.test(here.country) && ip && here.ip === ip && Math.abs(here.now - r.at) <= SAME_REQUEST_MS) ev.country = here.country;
  return ev;
}

/** Where the cursor and the rows live (D1 in the Worker, a plain object in the unit test). */
export interface WatchStore {
  /** The id of the last row handed to the watch; null when there is no cursor yet. */
  cursor(): Promise<number | null>;
  /** First run: put the cursor at the end of the log (old rows are not sent). */
  start(): Promise<void>;
  /** Move the cursor from `from` to `to`; false when someone else moved it first. */
  move(from: number, to: number): Promise<boolean>;
  rows(after: number, limit: number): Promise<AuditRowOut[]>;
}

export const CURSOR_START_SQL = "INSERT INTO logwatch_cursor (id, last_id, at) SELECT 1, COALESCE(MAX(id), 0), ?1 FROM audit WHERE true ON CONFLICT(id) DO NOTHING";

export const d1Store = (db: D1Database): WatchStore => ({
  cursor: async () => (await db.prepare("SELECT last_id FROM logwatch_cursor WHERE id = 1").first<{ last_id: number }>())?.last_id ?? null,
  start: async () => {
    // WHERE true: without it SQLite reads the ON of ON CONFLICT as a join's ON and the statement does not parse
    // (#5308: the first run in production failed here, so no row was ever sent)
    await db.prepare(CURSOR_START_SQL).bind(Date.now()).run();
  },
  move: async (from, to) => (await db.prepare("UPDATE logwatch_cursor SET last_id = ?2, at = ?3 WHERE id = 1 AND last_id = ?1").bind(from, to, Date.now()).run()).meta.changes === 1,
  rows: async (after, limit) => (await db.prepare("SELECT id, account_id, at, kind, ip FROM audit WHERE id > ? ORDER BY id LIMIT ?").bind(after, limit).all<AuditRowOut>()).results,
});

export interface WatchCfg {
  key: string;
  url: string;
}
/** The key and the address from the environment, or null (nothing is sent): both are needed, the address https. */
export function watchCfg(env: Pick<Env, "LOGWATCH_KEY" | "LOGWATCH_URL">): WatchCfg | null {
  const key = (env.LOGWATCH_KEY ?? "").trim();
  if (key.length < 20) return null;
  const url = (env.LOGWATCH_URL ?? "").trim();
  return /^https:\/\/[^/]+\//.test(url) ? { key, url } : null;
}

export interface ForwardResult {
  sent: number;
  skipped: number;
  batches: number;
  failed?: string;
}
/**
 * Send what is after the cursor. The cursor is moved first (two runs at once cannot send the same rows) and put
 * back when the post fails. Never throws.
 */
export async function forwardAudit(
  store: WatchStore,
  cfg: WatchCfg | null,
  o: { fetch?: typeof fetch; here?: { ip: string | null; country: string | null; now: number }; maxBatches?: number } = {},
): Promise<ForwardResult> {
  const res: ForwardResult = { sent: 0, skipped: 0, batches: 0 };
  if (!cfg) return res;
  const send = o.fetch ?? out("logwatch");
  try {
    let cur = await store.cursor();
    if (cur === null) {
      await store.start();
      return res;
    }
    for (let i = 0; i < (o.maxBatches ?? LOGWATCH_MAX_BATCHES); i++) {
      const rows = await store.rows(cur, LOGWATCH_BATCH);
      if (!rows.length) break;
      const last = rows[rows.length - 1]!.id;
      if (!(await store.move(cur, last))) break; // another run has these rows
      const events = rows.map((r) => toEvent(r, o.here)).filter((e): e is WatchEvent => e !== null);
      res.skipped += rows.length - events.length;
      if (events.length) {
        let why = "";
        try {
          const r = await send(cfg.url, { method: "POST", headers: { authorization: `Bearer ${cfg.key}`, "content-type": "application/json" }, body: JSON.stringify({ events }) });
          // 429 = the watch's daily limit: it took what it could and sending again would not help
          if (!r.ok && r.status !== 429) why = `status ${r.status}`;
        } catch (e) {
          why = String((e as Error)?.message ?? e).slice(0, 80);
        }
        if (why) {
          await store.move(last, cur).catch(() => false); // back, for the next run
          res.failed = why;
          break;
        }
        res.sent += events.length;
        res.batches++;
      }
      cur = last;
      if (rows.length < LOGWATCH_BATCH) break;
    }
  } catch (e) {
    res.failed = String((e as Error)?.message ?? e).slice(0, 80);
  }
  return res;
}
