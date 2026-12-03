// File attachments (v0.13). The server stores ciphertext it
// cannot read: the per-file key, the file name and the media type are inside
// the encrypted item body (packages/core/src/attach.ts). What the server knows
// is the ciphertext size, the item it hangs on, and who uploaded it.
//
// Limits come from the edition (src/edition.ts): counted per uploader where files
// are ADDED, never where they are read. The open edition has no count and no size limit.
//
// Removal: deleting an item removes its files at once; the daily sweep removes
// files whose item is gone or was never saved (24 h), and files of vaults that
// no longer exist. R2 object first, then the row, so a failure is retried.
import type { Config } from "./config.ts";
import { edition } from "./edition.ts";
import type { AddCheck } from "./self.ts";

export type { AddCheck };

/** An upload whose item was never saved is removed after this long. */
export const ORPHAN_MS = 24 * 3600 * 1000;

export const objectKey = (id: string) => `a/${id}`;

export interface AttachmentRow {
  id: string;
  vault_id: string;
  item_id: string;
  account_id: string;
  size: number;
  created_at: number;
}

/**
 * May `accountId` add one more attachment of `size` ciphertext bytes?
 * null = yes. `acceptCharge` is the caller's consent to a charge the edition may ask for.
 * A first answer before anything is uploaded; `reserve` decides for good.
 */
export async function checkAdd(db: D1Database, cfg: Config, accountId: string, size: number, acceptCharge: boolean): Promise<AddCheck> {
  const rule = await edition.attachRule(db, cfg, accountId);
  return rule.verdict(size, rule.counted ? await countOf(db, accountId) : 0, acceptCharge);
}

/**
 * Reserves the row for a new attachment. The count and the insert are ONE statement, so
 * uploads sent at once cannot go past the edition's ceiling.
 * null = reserved; otherwise the refusal (409 when the id is taken).
 */
export async function reserve(
  db: D1Database,
  cfg: Config,
  r: Omit<AttachmentRow, "created_at">,
  acceptCharge: boolean,
): Promise<AddCheck | { status: 409; body: { error: "attachment already exists" } }> {
  const rule = await edition.attachRule(db, cfg, r.account_id);
  const ins = await db
    .prepare(
      `INSERT INTO attachment (id, vault_id, item_id, account_id, size, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE (SELECT COUNT(*) FROM attachment WHERE account_id = ?4) < ?7
       ON CONFLICT(id) DO NOTHING`,
    )
    .bind(r.id, r.vault_id, r.item_id, r.account_id, r.size, Date.now(), rule.ceiling(acceptCharge))
    .run();
  if (ins.meta.changes) return null;
  if (await db.prepare("SELECT 1 AS x FROM attachment WHERE id = ?").bind(r.id).first()) {
    return { status: 409, body: { error: "attachment already exists" } };
  }
  const count = await countOf(db, r.account_id);
  return rule.verdict(r.size, count, acceptCharge) ?? { status: 402, body: { error: "limit", limit: rule.ceiling(acceptCharge) } };
}

export async function countOf(db: D1Database, accountId: string): Promise<number> {
  const r = await db.prepare("SELECT COUNT(*) AS n FROM attachment WHERE account_id = ?").bind(accountId).first<{ n: number }>();
  return r?.n ?? 0;
}

/** Removes R2 objects, then their rows. Returns how many were removed. */
export async function removeRows(db: D1Database, bucket: R2Bucket, ids: string[]): Promise<number> {
  if (!ids.length) return 0;
  await bucket.delete(ids.map(objectKey));
  const ph = ids.map(() => "?").join(",");
  await db.prepare(`DELETE FROM attachment WHERE id IN (${ph})`).bind(...ids).run();
  return ids.length;
}

/** Every attachment of one item (the item was deleted). */
export async function removeForItem(db: D1Database, bucket: R2Bucket, vaultId: string, itemId: string): Promise<number> {
  const { results } = await db.prepare("SELECT id FROM attachment WHERE vault_id = ? AND item_id = ?").bind(vaultId, itemId).all<{ id: string }>();
  return removeRows(db, bucket, results.map((r) => r.id));
}

/**
 * Daily sweep: files whose vault is gone, whose item is a tombstone, or whose
 * item was never saved within ORPHAN_MS. Batches of 100 (R2 delete takes up to 1000 keys).
 */
export async function sweep(db: D1Database, bucket: R2Bucket, now = Date.now()): Promise<number> {
  let total = 0;
  for (let round = 0; round < 20; round++) {
    const { results } = await db
      .prepare(
        `SELECT a.id FROM attachment a
         WHERE NOT EXISTS (SELECT 1 FROM vault v WHERE v.id = a.vault_id)
            OR EXISTS (SELECT 1 FROM item i WHERE i.vault_id = a.vault_id AND i.id = a.item_id AND i.deleted_at IS NOT NULL)
            OR (a.created_at < ? AND NOT EXISTS (SELECT 1 FROM item i WHERE i.vault_id = a.vault_id AND i.id = a.item_id))
         LIMIT 100`,
      )
      .bind(now - ORPHAN_MS)
      .all<{ id: string }>();
    if (!results.length) break;
    total += await removeRows(db, bucket, results.map((r) => r.id));
  }
  return total;
}
