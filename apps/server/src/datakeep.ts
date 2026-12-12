// Retention of rows that had no end (ASVS V14.2.7・#1492): invite codes and support requests.
//
// Both editions. Runs from the daily cron (src/index.ts). The periods are here and only here; the
// protection table in SEC-003-isms/05-assets.md (「機密度ごとの保護要件」) and the privacy policy quote them.
import { POLICY } from "./config.ts";

const DAY = 864e5;

/** An invite code is removed this long after it stopped being usable (used, or expired). */
export const INVITE_KEEP_MS = 90 * DAY;
/** A support request that is not waiting for the operator is removed this long after its last message (13 months, like the audit log). */
export const SUPPORT_KEEP_MS = 396 * DAY;

/** Daily: removes finished invite codes and old support requests. Returns the counts. */
export async function dataRetention(db: D1Database, now = Date.now()): Promise<{ invite: number; support_ticket: number; support_msg: number }> {
  const inviteBefore = now - INVITE_KEEP_MS;
  const supportBefore = now - SUPPORT_KEEP_MS;
  // Codes stored before ASVS V6.4.1 have no expires_at: they lapse inviteMaxTtlSeconds after creation (src/routes/invites.ts).
  const old = "SELECT id FROM support_ticket WHERE status <> 'open' AND updated_at < ?";
  const r = await db.batch([
    db
      .prepare("DELETE FROM invite WHERE COALESCE(used_at, expires_at, created_at + ?) < ?")
      .bind(POLICY.inviteMaxTtlSeconds * 1000, inviteBefore),
    db.prepare(`DELETE FROM support_msg WHERE ticket_id IN (${old})`).bind(supportBefore),
    db.prepare(`DELETE FROM support_ticket WHERE id IN (${old})`).bind(supportBefore),
  ]);
  return { invite: r[0]?.meta.changes ?? 0, support_msg: r[1]?.meta.changes ?? 0, support_ticket: r[2]?.meta.changes ?? 0 };
}
