import { type Hono } from "hono";
import { removeForItem as removeItemAttachments } from "../attachments.ts";
import { POLICY } from "../config.ts";
import { isBlob } from "../util.ts";
import { type App, audit, type C, idParam, json, overLimit, parseIfMatch, requireSession } from "../http.ts";
import { vaultAccess } from "./vaults.ts";

const SYNC_PAGE = 500;

/** An item stays in the trash this long, then the daily cron wipes it (v0.29). */
export const TRASH_MS = 30 * 24 * 3600_000;

const NEXT_SEQ = "(SELECT COALESCE(MAX(seq), 0) + 1 FROM item WHERE vault_id = ?)";

/** The vault's key generation equals ?, as an SQL condition (binds: vault id, key_gen). */
const KEY_GEN_IS = "(SELECT key_gen FROM vault WHERE id = ?) = ?";

async function conflict(c: C, vaultId: string, id: string, gen?: number) {
  const [cur, v] = await c.env.DB.batch<{ revision?: number; key_gen?: number }>([
    c.env.DB.prepare("SELECT revision FROM item WHERE vault_id = ? AND id = ?").bind(vaultId, id),
    c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(vaultId),
  ]);
  const keyGen = v!.results[0]?.key_gen ?? 0;
  // The vault key was rotated (a member was removed): the client reloads it and writes again.
  if (gen !== undefined && keyGen !== gen) return c.json({ error: "vault key changed", key_gen: keyGen }, 409);
  return c.json({ error: "revision mismatch", revision: cur!.results[0]?.revision ?? 0 }, 409);
}

/** 監査 T-09: trash and delete-for-good share one per-account budget a minute. */
const deleteLimited = (c: C, accountId: string) => overLimit(c, `del:${accountId}`, POLICY.deleteMaxPerMinute, 60_000);

export function itemRoutes(app: Hono<App>) {
  app.get("/api/sync", requireSession, async (c) => {
    const sinceRaw = c.req.query("since") ?? "0";
    if (!/^\d{1,15}$/.test(sinceRaw)) return c.json({ error: "invalid cursor" }, 400);
    // ?trash=1: trashed rows come with their ciphertext and trashed: true; without it
    // (clients before v0.29) they look like tombstones, so nobody shows them as live.
    const withTrash = c.req.query("trash") === "1";
    const v = await vaultAccess(c, false);
    if ("res" in v) return v.res;
    const { results } = await c.env.DB.prepare(
      `SELECT id, revision, seq, wrapped_ik, body, updated_at, deleted_at, trashed_at FROM item
       WHERE vault_id = ? AND seq > ? ORDER BY seq LIMIT ?`,
    )
      .bind(v.vaultId, Number(sinceRaw), SYNC_PAGE + 1)
      .all<{
        id: string;
        revision: number;
        seq: number;
        wrapped_ik: string | null;
        body: string | null;
        updated_at: number;
        deleted_at: number | null;
        trashed_at: number | null;
      }>();
    const page = results.slice(0, SYNC_PAGE);
    return c.json({
      vault_id: v.vaultId,
      cursor: page.length ? page[page.length - 1]!.seq : Number(sinceRaw),
      has_more: results.length > SYNC_PAGE,
      items: page.map((r) => {
        const hidden = r.trashed_at !== null && !withTrash;
        return {
          id: r.id,
          revision: r.revision,
          wrapped_ik: hidden ? null : r.wrapped_ik,
          body: hidden ? null : r.body,
          updated_at: r.updated_at,
          deleted: r.deleted_at !== null || hidden,
          ...(withTrash && r.trashed_at !== null && r.deleted_at === null ? { trashed: true, trashed_at: r.trashed_at } : {}),
        };
      }),
    });
  });

  app.put("/api/items/:id", requireSession, async (c) => {
    const accountId = c.get("session").accountId;
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid item id" }, 400);
    const expected = parseIfMatch(c);
    if (expected === null) return c.json({ error: "If-Match revision required" }, 428);
    const b = await json(c);
    if (!isBlob(b?.wrapped_ik, 128) || !isBlob(b?.body, POLICY.maxItemBytes)) return c.json({ error: "invalid request" }, 400);
    const v = await vaultAccess(c, true);
    if ("res" in v) return v.res;
    // The key generation the IK was wrapped under (absent = 0: personal vaults never rotate).
    const genRaw = c.req.query("key_gen") ?? "0";
    if (!/^\d{1,9}$/.test(genRaw)) return c.json({ error: "invalid key_gen" }, 400);
    const gen = Number(genRaw);
    const now = Date.now();
    const revision = expected + 1;

    if (expected === 0) {
      // A shared vault stays small enough that removing a member can re-wrap every item in one request.
      const full = await c.env.DB.prepare(
        "SELECT 1 FROM vault WHERE id = ? AND kind = 'shared' AND (SELECT COUNT(*) FROM item WHERE vault_id = ? AND deleted_at IS NULL) >= ?",
      )
        .bind(v.vaultId, v.vaultId, POLICY.maxSharedVaultItems)
        .first();
      if (full) return c.json({ error: "vault is full" }, 413);
    }

    const res =
      expected === 0
        ? await c.env.DB.prepare(
            `INSERT INTO item (vault_id, id, account_id, revision, seq, wrapped_ik, body, updated_at, deleted_at)
             SELECT ?, ?, ?, 1, ${NEXT_SEQ}, ?, ?, ?, NULL WHERE ${KEY_GEN_IS}
             ON CONFLICT(vault_id, id) DO NOTHING`,
          )
            .bind(v.vaultId, id, accountId, v.vaultId, b!.wrapped_ik as string, b!.body as string, now, v.vaultId, gen)
            .run()
        : await c.env.DB.prepare(
            `UPDATE item SET revision = revision + 1, seq = ${NEXT_SEQ}, account_id = ?, wrapped_ik = ?, body = ?, updated_at = ?, deleted_at = NULL, trashed_at = NULL
             WHERE vault_id = ? AND id = ? AND revision = ? AND ${KEY_GEN_IS}`,
          )
            .bind(v.vaultId, accountId, b!.wrapped_ik as string, b!.body as string, now, v.vaultId, id, expected, v.vaultId, gen)
            .run();
    if (!res.meta.changes) return conflict(c, v.vaultId, id, gen);
    await audit(c, accountId, "item_put"); // no item id: the audit log must not say which items change
    return c.json({ id, revision });
  });

  // v0.29: to the trash and back. Like a write: the client sends the body encrypted
  // again for the next revision (a body is bound to its revision), so a server can
  // not replay an old body. revision and seq move so every device sees the change.
  for (const [path, toTrash] of [
    ["/api/items/:id/trash", true],
    ["/api/items/:id/restore", false],
  ] as const) {
    app.post(path, requireSession, async (c) => {
      const accountId = c.get("session").accountId;
      if (toTrash && (await deleteLimited(c, accountId))) return c.json({ error: "too many requests" }, 429);
      const id = idParam(c);
      if (!id) return c.json({ error: "invalid item id" }, 400);
      const expected = parseIfMatch(c);
      if (expected === null) return c.json({ error: "If-Match revision required" }, 428);
      const b = await json(c);
      if (!isBlob(b?.wrapped_ik, 128) || !isBlob(b?.body, POLICY.maxItemBytes)) return c.json({ error: "invalid request" }, 400);
      const v = await vaultAccess(c, true);
      if ("res" in v) return v.res;
      const genRaw = c.req.query("key_gen") ?? "0";
      if (!/^\d{1,9}$/.test(genRaw)) return c.json({ error: "invalid key_gen" }, 400);
      const gen = Number(genRaw);
      const now = Date.now();
      const res = await c.env.DB.prepare(
        `UPDATE item SET revision = revision + 1, seq = ${NEXT_SEQ}, account_id = ?, wrapped_ik = ?, body = ?, updated_at = ?, trashed_at = ?
         WHERE vault_id = ? AND id = ? AND revision = ? AND deleted_at IS NULL AND trashed_at IS ${toTrash ? "NULL" : "NOT NULL"} AND ${KEY_GEN_IS}`,
      )
        .bind(v.vaultId, accountId, b!.wrapped_ik as string, b!.body as string, now, toTrash ? now : null, v.vaultId, id, expected, v.vaultId, gen)
        .run();
      if (!res.meta.changes) return conflict(c, v.vaultId, id, gen);
      await audit(c, accountId, toTrash ? "item_trash" : "item_restore");
      return c.json({ id, revision: expected + 1, trashed: toTrash });
    });
  }

  // 監査 T-09: only an item in the trash can be deleted for good; anything else is moved there first
  // (POST …/trash, which the client must encrypt again: the server cannot do it for an old client).
  app.delete("/api/items/:id", requireSession, async (c) => {
    const accountId = c.get("session").accountId;
    if (await deleteLimited(c, accountId)) return c.json({ error: "too many requests" }, 429);
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid item id" }, 400);
    const expected = parseIfMatch(c);
    if (expected === null) return c.json({ error: "If-Match revision required" }, 428);
    const v = await vaultAccess(c, true);
    if ("res" in v) return v.res;
    const res = await c.env.DB.prepare(
      `UPDATE item SET revision = revision + 1, seq = (SELECT COALESCE(MAX(seq), 0) + 1 FROM item WHERE vault_id = ?2),
         account_id = ?5, wrapped_ik = NULL, body = NULL, updated_at = ?1, deleted_at = ?1
       WHERE vault_id = ?2 AND id = ?3 AND revision = ?4 AND deleted_at IS NULL AND trashed_at IS NOT NULL`,
    )
      .bind(Date.now(), v.vaultId, id, expected, accountId)
      .run();
    if (!res.meta.changes) {
      const live = await c.env.DB.prepare("SELECT revision FROM item WHERE vault_id = ? AND id = ? AND deleted_at IS NULL AND trashed_at IS NULL")
        .bind(v.vaultId, id)
        .first<{ revision: number }>();
      if (live) return c.json({ error: "trash first", revision: live.revision }, 409);
      return conflict(c, v.vaultId, id);
    }
    // The item's files go with it (R2 object, then row; the daily sweep retries a failure).
    if (c.env.FILES) await removeItemAttachments(c.env.DB, c.env.FILES, v.vaultId, id);
    await audit(c, accountId, "item_delete");
    return c.json({ id, revision: expected + 1, deleted: true });
  });
}

/**
 * Daily cron: items in the trash longer than TRASH_MS become tombstones (the
 * attachment sweep then removes their files). One row at a time so each gets its own seq.
 */
export async function purgeTrash(db: D1Database, now = Date.now(), limit = 500): Promise<number> {
  const { results } = await db
    .prepare("SELECT vault_id, id FROM item WHERE trashed_at IS NOT NULL AND trashed_at < ? AND deleted_at IS NULL LIMIT ?")
    .bind(now - TRASH_MS, limit)
    .all<{ vault_id: string; id: string }>();
  let n = 0;
  for (const r of results) {
    const res = await db
      .prepare(
        `UPDATE item SET revision = revision + 1, seq = (SELECT COALESCE(MAX(seq), 0) + 1 FROM item WHERE vault_id = ?2),
           wrapped_ik = NULL, body = NULL, updated_at = ?1, deleted_at = ?1, trashed_at = NULL
         WHERE vault_id = ?2 AND id = ?3 AND trashed_at IS NOT NULL AND trashed_at < ?4 AND deleted_at IS NULL`,
      )
      .bind(now, r.vault_id, r.id, now - TRASH_MS)
      .run();
    n += res.meta.changes;
  }
  return n;
}
