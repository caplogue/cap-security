// ---------- the audit log as a keyed chain, and how long it is kept ----------
// With the secret AUDIT_KEY set, every audit row is sealed into a chain:
//   a_mac = HMAC(AUDIT_KEY, "a|" + account_id)      (empty string for NULL)
//   i_mac = HMAC(AUDIT_KEY, "i|" + ip)
//   mac   = HMAC(AUDIT_KEY, prev_mac | id | at | kind | a_mac | i_mac)
// prev_mac is the mac of the row before (or of the anchor, see below). Someone who can write the
// database but does not hold AUDIT_KEY cannot add, remove, reorder or change a row (its time, its
// kind, the account or the address) without GET /api/admin/audit/verify naming the first row that
// no longer fits.
//
// The account id and the address are covered through their own MACs, so they can be erased
// without breaking the chain: the address after AUDIT_IP_DAYS, both when the account is deleted
// (the rows stay, anonymous). An erased field is not checked; a changed one is.
//
// Rows are written as before (one INSERT, from any route) and sealed just after, in id order, by
// sealAudit(). Two sealers at once compute the same macs (the chain is deterministic) and every
// update checks the chain's end has not moved, so neither can skip or fork it. Rows still unsealed
// are sealed by the daily cron and before every verify.
//
// Retention (AUDIT_RETENTION_DAYS): rows older than that are deleted from the start of the log.
// The mac of the last deleted row is kept in audit_anchor, and verification starts from it.
// Rows from before the chain existed (id <= the anchor at migration 0036) are not checked.
//
// Without AUDIT_KEY nothing here runs and the log behaves as it always did (self-hosted servers).
import { toHex, utf8 } from "@cap/core/encoding";
import { type Hono } from "hono";
import { type App, requireAdmin } from "./http.ts";
import { hmacSha256 } from "./util.ts";

const SEAL_PAGE = 200;
const VERIFY_PAGE = 1000;
const DAY = 24 * 60 * 60 * 1000;

export interface AuditRow {
  id: number;
  account_id: string | null;
  at: number;
  kind: string;
  ip: string | null;
}
interface SealedRow extends AuditRow {
  prev_mac: string | null;
  mac: string | null;
  a_mac: string | null;
  i_mac: string | null;
}

/** The chain key from the secret, or null (no chain). At least 32 characters. */
export function auditKey(secret: string | undefined): Uint8Array | null {
  const s = (secret ?? "").trim();
  return s.length >= 32 ? utf8(s) : null;
}

const mac = async (key: Uint8Array, s: string) => toHex(await hmacSha256(key, utf8(s)));
export const accountMac = (key: Uint8Array, accountId: string | null) => mac(key, `a|${accountId ?? ""}`);
export const ipMac = (key: Uint8Array, ip: string | null) => mac(key, `i|${ip ?? ""}`);
export const rowMac = (key: Uint8Array, prev: string, r: { id: number; at: number; kind: string }, aMac: string, iMac: string) =>
  mac(key, `${prev}|${r.id}|${r.at}|${r.kind}|${aMac}|${iMac}`);

async function anchor(db: D1Database): Promise<{ last_id: number; mac: string }> {
  return (await db.prepare("SELECT last_id, mac FROM audit_anchor WHERE id = 1").first<{ last_id: number; mac: string }>()) ?? { last_id: 0, mac: "" };
}

/** The end of the sealed chain: its last row, or the anchor. */
async function chainEnd(db: D1Database): Promise<{ id: number; mac: string }> {
  const a = await anchor(db);
  const r = await db
    .prepare("SELECT id, mac FROM audit WHERE mac IS NOT NULL AND id > ? ORDER BY id DESC LIMIT 1")
    .bind(a.last_id)
    .first<{ id: number; mac: string }>();
  return r ?? { id: a.last_id, mac: a.mac };
}

/** Seals the rows written since the chain's end. Returns how many rows this call sealed. */
export async function sealAudit(db: D1Database, key: Uint8Array): Promise<number> {
  let sealed = 0;
  for (let round = 0; round < 20; round++) {
    const end = await chainEnd(db);
    const { results } = await db
      .prepare("SELECT id, account_id, at, kind, ip FROM audit WHERE id > ? AND mac IS NULL ORDER BY id LIMIT ?")
      .bind(end.id, SEAL_PAGE)
      .all<AuditRow>();
    if (!results.length) return sealed;
    let prevId = end.id;
    let prev = end.mac;
    const stmts: D1PreparedStatement[] = [];
    for (const r of results) {
      const a = await accountMac(key, r.account_id);
      const i = await ipMac(key, r.ip);
      const m = await rowMac(key, prev, r, a, i);
      // only if this row is still unsealed and the chain still ends at the row before it
      stmts.push(
        db
          .prepare(
            `UPDATE audit SET prev_mac = ?1, mac = ?2, a_mac = ?3, i_mac = ?4 WHERE id = ?5 AND mac IS NULL
               AND NOT EXISTS (SELECT 1 FROM audit WHERE mac IS NOT NULL AND id > ?6)
               AND (?6 = (SELECT last_id FROM audit_anchor WHERE id = 1) OR EXISTS (SELECT 1 FROM audit WHERE id = ?6 AND mac = ?1))`,
          )
          .bind(prev, m, a, i, r.id, prevId),
      );
      prevId = r.id;
      prev = m;
    }
    const res = await db.batch(stmts);
    const n = res.reduce((s, x) => s + (x.meta.changes ?? 0), 0);
    sealed += n;
    // all done when this was the last page and nobody else moved the chain meanwhile
    if (n === results.length && results.length < SEAL_PAGE) return sealed;
  }
  return sealed;
}

export interface VerifyResult {
  ok: boolean;
  checked: number;
  /** rows that do not fit the chain (the first 100) */
  broken: { id: number; why: string }[];
  /** rows still unsealed after sealing (should be none) */
  unsealed: number;
  from: number;
  last: { id: number; mac: string } | null;
}

/** Walks the chain from the anchor. Seals first, so only tampering is reported. */
export async function verifyAudit(db: D1Database, key: Uint8Array): Promise<VerifyResult> {
  await sealAudit(db, key);
  const a = await anchor(db);
  const out: VerifyResult = { ok: true, checked: 0, broken: [], unsealed: 0, from: a.last_id, last: null };
  const bad = (id: number, why: string) => {
    out.ok = false;
    if (out.broken.length < 100) out.broken.push({ id, why });
  };
  let prev = a.mac;
  let after = a.last_id;
  for (;;) {
    const { results } = await db
      .prepare("SELECT id, account_id, at, kind, ip, prev_mac, mac, a_mac, i_mac FROM audit WHERE id > ? ORDER BY id LIMIT ?")
      .bind(after, VERIFY_PAGE)
      .all<SealedRow>();
    for (const r of results) {
      after = r.id;
      if (!r.mac) {
        out.unsealed++;
        bad(r.id, "unsealed");
        continue;
      }
      out.checked++;
      if (r.prev_mac !== prev) bad(r.id, "a row before it was removed or changed");
      else if (r.account_id !== null && r.a_mac !== (await accountMac(key, r.account_id))) bad(r.id, "account changed");
      else if (r.ip !== null && r.i_mac !== (await ipMac(key, r.ip))) bad(r.id, "address changed");
      else if (r.mac !== (await rowMac(key, r.prev_mac ?? "", r, r.a_mac ?? "", r.i_mac ?? ""))) bad(r.id, "row changed");
      prev = r.mac;
      out.last = { id: r.id, mac: r.mac };
    }
    if (results.length < VERIFY_PAGE) break;
  }
  if (!out.last && a.last_id) out.last = { id: a.last_id, mac: a.mac };
  return out;
}

export interface RetentionCfg {
  /** delete rows older than this many days (0 = keep) */
  days: number;
  /** erase the address of rows older than this many days (0 = keep) */
  ipDays: number;
}

export function retentionCfg(env: { AUDIT_RETENTION_DAYS?: string; AUDIT_IP_DAYS?: string }): RetentionCfg {
  const n = (v: string | undefined) => {
    const x = Number((v ?? "").trim() || 0);
    return Number.isInteger(x) && x > 0 ? x : 0;
  };
  return { days: n(env.AUDIT_RETENTION_DAYS), ipDays: n(env.AUDIT_IP_DAYS) };
}

/**
 * The daily cron: seal what is left, erase old addresses, delete old rows from the start of the
 * log (with a key, only sealed ones, and the anchor moves to the last deleted row in the same batch).
 */
export async function auditRetention(db: D1Database, key: Uint8Array | null, cfg: RetentionCfg, now = Date.now()) {
  if (key) await sealAudit(db, key);
  const out = { ipErased: 0, deleted: 0 };
  if (cfg.ipDays) {
    const r = await db.prepare("UPDATE audit SET ip = NULL WHERE ip IS NOT NULL AND at < ?").bind(now - cfg.ipDays * DAY).run();
    out.ipErased = r.meta.changes ?? 0;
  }
  if (!cfg.days) return out;
  const cut = now - cfg.days * DAY;
  if (!key) {
    out.deleted = (await db.prepare("DELETE FROM audit WHERE at < ?").bind(cut).run()).meta.changes ?? 0;
    return out;
  }
  // the newest old row that has no younger row before it: delete only a prefix of the log
  const last = await db
    .prepare(
      `SELECT id, mac FROM audit WHERE at < ?1 AND id < COALESCE((SELECT MIN(id) FROM audit WHERE at >= ?1 OR (mac IS NULL AND id > (SELECT last_id FROM audit_anchor WHERE id = 1))), 9e18)
         ORDER BY id DESC LIMIT 1`,
    )
    .bind(cut)
    .first<{ id: number; mac: string | null }>();
  if (!last) return out;
  const a = await anchor(db);
  const stmts: D1PreparedStatement[] = [];
  if (last.id > a.last_id && last.mac) {
    stmts.push(db.prepare("UPDATE audit_anchor SET last_id = ?1, mac = ?2 WHERE id = 1 AND last_id < ?1").bind(last.id, last.mac));
  }
  stmts.push(db.prepare("DELETE FROM audit WHERE id <= ?").bind(last.id));
  const res = await db.batch(stmts);
  out.deleted = res[res.length - 1]!.meta.changes ?? 0;
  return out;
}

/** The rows written in the last `hours` hours and the chain's end, for the daily off-site copy. */
export async function auditExport(db: D1Database, now = Date.now(), hours = 26) {
  const { results } = await db
    .prepare("SELECT id, account_id, at, kind, ip, prev_mac, mac, a_mac, i_mac FROM audit WHERE at >= ? ORDER BY id")
    .bind(now - hours * 60 * 60 * 1000)
    .all<SealedRow>();
  return { at: now, anchor: await anchor(db), end: await chainEnd(db), rows: results };
}

// ---------- the operator's check ----------

/** GET /api/admin/audit/verify (Bearer ADMIN_TOKEN): walks the chain; 404 without AUDIT_KEY. */
export function auditRoutes(app: Hono<App>) {
  app.get("/api/admin/audit/verify", requireAdmin("accounts"), async (c) => {
    const key = auditKey(c.env.AUDIT_KEY);
    if (!key) return c.json({ error: "the audit chain is off" }, 404);
    return c.json(await verifyAudit(c.env.DB, key));
  });
}
