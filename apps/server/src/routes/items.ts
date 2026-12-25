import { type Hono } from "hono";
import { removeForItem as removeItemAttachments } from "../attachments.ts";
import { ID_RE } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { isBlob } from "../util.ts";
import { type App, audit, type C, idParam, json, overLimit, parseIfMatch, requireSession } from "../http.ts";
import { vaultAccess } from "./vaults.ts";

const SYNC_PAGE = 500;

/** #2321: POST /api/items/batch takes at most this many new items, and this much ciphertext (body), at once. */
export const IMPORT_BATCH_MAX = 100;
export const IMPORT_BATCH_BYTES = 1536 * 1024; // under POLICY.maxBodyBytes (2 MiB) with the JSON around it

/** An item stays in the trash this long, then the daily cron wipes it (v0.29). */
export const TRASH_MS = 30 * 24 * 3600_000;

const NEXT_SEQ = "(SELECT COALESCE(MAX(seq), 0) + 1 FROM item WHERE vault_id = ?)";

/** 監査 T-09: earlier versions kept per item, and for how long (migrations/0039_item_history.sql). */
export const ITEM_HISTORY_MAX = 10;
export const ITEM_HISTORY_MS = 30 * 24 * 3600_000;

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

/** The rows of one page of GET /api/sync. */
export const SYNC_PAGE_ROWS = SYNC_PAGE;

/**
 * The answer of GET /api/sync for a vault the caller may read (the route checks that with vaultAccess first).
 * #3352: also what a sign-in's `first.sync[<vault>]` is, after the same check (src/first.ts).
 */
export async function syncBody(c: C, vaultId: string, since: number, withTrash: boolean) {
  // 監査 T-10: the manifest is read in the same batch as the rows, so it never signs a seq
  // beyond the last row of the last page (the client treats that as withholding).
  const [rows, man] = await c.env.DB.batch<Record<string, unknown>>([
    c.env.DB.prepare(
      `SELECT id, revision, seq, wrapped_ik, body, updated_at, deleted_at, trashed_at FROM item
         WHERE vault_id = ? AND seq > ? ORDER BY seq LIMIT ?`,
    ).bind(vaultId, since, SYNC_PAGE + 1),
    c.env.DB.prepare("SELECT seq, key_gen, hash, mac FROM vault_manifest WHERE vault_id = ?").bind(vaultId),
  ]);
  const results = rows!.results as {
    id: string;
    revision: number;
    seq: number;
    wrapped_ik: string | null;
    body: string | null;
    updated_at: number;
    deleted_at: number | null;
    trashed_at: number | null;
  }[];
  const page = results.slice(0, SYNC_PAGE);
  return {
    vault_id: vaultId,
    cursor: page.length ? page[page.length - 1]!.seq : since,
    has_more: results.length > SYNC_PAGE,
    manifest: (man!.results[0] as { seq: number; key_gen: number; hash: string; mac: string } | undefined) ?? null,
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
  };
}

export function itemRoutes(app: Hono<App>) {
  app.get("/api/sync", requireSession, async (c) => {
    const sinceRaw = c.req.query("since") ?? "0";
    if (!/^\d{1,15}$/.test(sinceRaw)) return c.json({ error: "invalid cursor" }, 400);
    // ?trash=1: trashed rows come with their ciphertext and trashed: true; without it
    // (clients before v0.29) they look like tombstones, so nobody shows them as live.
    const withTrash = c.req.query("trash") === "1";
    const v = await vaultAccess(c, false);
    if ("res" in v) return v.res;
    return c.json(await syncBody(c, v.vaultId, Number(sinceRaw), withTrash));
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
             ON CONFLICT(vault_id, id) DO NOTHING RETURNING seq`,
          )
            .bind(v.vaultId, id, accountId, v.vaultId, b!.wrapped_ik as string, b!.body as string, now, v.vaultId, gen)
            .run<{ seq: number }>()
        : (
            await c.env.DB.batch<{ seq: number }>([
              // 監査 T-09: the version about to be overwritten goes to item_history first, under the same
              // conditions as the UPDATE below (same transaction), so a refused write copies nothing.
              c.env.DB.prepare(
                `INSERT OR IGNORE INTO item_history (vault_id, id, revision, key_gen, wrapped_ik, body, saved_at)
                 SELECT vault_id, id, revision, ?4, wrapped_ik, body, ?5 FROM item
                 WHERE vault_id = ?1 AND id = ?2 AND revision = ?3 AND wrapped_ik IS NOT NULL AND body IS NOT NULL
                   AND (SELECT key_gen FROM vault WHERE id = ?1) = ?4`,
              ).bind(v.vaultId, id, expected, gen, now),
              c.env.DB.prepare(
                `UPDATE item SET revision = revision + 1, seq = ${NEXT_SEQ}, account_id = ?, wrapped_ik = ?, body = ?, updated_at = ?, deleted_at = NULL, trashed_at = NULL
                 WHERE vault_id = ? AND id = ? AND revision = ? AND ${KEY_GEN_IS} RETURNING seq`,
              ).bind(v.vaultId, accountId, b!.wrapped_ik as string, b!.body as string, now, v.vaultId, id, expected, v.vaultId, gen),
              // keep the newest ITEM_HISTORY_MAX
              c.env.DB.prepare(
                `DELETE FROM item_history WHERE vault_id = ?1 AND id = ?2 AND revision NOT IN
                   (SELECT revision FROM item_history WHERE vault_id = ?1 AND id = ?2 ORDER BY revision DESC LIMIT ?3)`,
              ).bind(v.vaultId, id, ITEM_HISTORY_MAX),
            ])
          )[1]!;
    if (!res.meta.changes) return conflict(c, v.vaultId, id, gen);
    await audit(c, accountId, "item_put"); // no item id: the audit log must not say which items change
    // seq: the client signs the vault manifest for it (監査 T-10)
    return c.json({ id, revision, seq: res.results[0]?.seq });
  });

  /**
   * #2321: many new items in one request (an import of thousands). Same rules as PUT /api/items/:id
   * with If-Match 0 — each body encrypted on the client for revision 1, under the vault's current key
   * generation — but one D1 batch (one transaction) for up to IMPORT_BATCH_MAX items, so an import is
   * a few dozen requests instead of two per item. Each item gets its own seq, in order; an item whose
   * id is already taken (or all of them, when the key generation moved) comes back with seq null and
   * the client writes it the ordinary way.
   */
  app.post("/api/items/batch", requireSession, async (c) => {
    const accountId = c.get("session").accountId;
    const b = await json(c);
    const list = b?.items;
    if (!Array.isArray(list) || !list.length || list.length > IMPORT_BATCH_MAX) return c.json({ error: "invalid request" }, 400);
    let bytes = 0;
    const ids = new Set<string>();
    for (const it of list as Record<string, unknown>[]) {
      if (!it || typeof it !== "object" || typeof it.id !== "string" || !ID_RE.test(it.id) || ids.has(it.id)) return c.json({ error: "invalid request" }, 400);
      if (!isBlob(it.wrapped_ik, 128) || !isBlob(it.body, POLICY.maxItemBytes)) return c.json({ error: "invalid request" }, 400);
      ids.add(it.id);
      bytes += (it.body as string).length;
    }
    if (bytes > IMPORT_BATCH_BYTES) return c.json({ error: "batch too large" }, 413);
    const v = await vaultAccess(c, true);
    if ("res" in v) return v.res;
    const genRaw = c.req.query("key_gen") ?? "0";
    if (!/^\d{1,9}$/.test(genRaw)) return c.json({ error: "invalid key_gen" }, 400);
    const gen = Number(genRaw);
    const full = await c.env.DB.prepare(
      "SELECT 1 FROM vault WHERE id = ? AND kind = 'shared' AND (SELECT COUNT(*) FROM item WHERE vault_id = ? AND deleted_at IS NULL) + ? > ?",
    )
      .bind(v.vaultId, v.vaultId, list.length, POLICY.maxSharedVaultItems)
      .first();
    if (full) return c.json({ error: "vault is full" }, 413);
    const now = Date.now();
    const stmt = c.env.DB.prepare(
      `INSERT INTO item (vault_id, id, account_id, revision, seq, wrapped_ik, body, updated_at, deleted_at)
       SELECT ?, ?, ?, 1, ${NEXT_SEQ}, ?, ?, ?, NULL WHERE ${KEY_GEN_IS}
       ON CONFLICT(vault_id, id) DO NOTHING RETURNING seq`,
    );
    const res = await c.env.DB.batch<{ seq: number }>(
      (list as { id: string; wrapped_ik: string; body: string }[]).map((it) =>
        stmt.bind(v.vaultId, it.id, accountId, v.vaultId, it.wrapped_ik, it.body, now, v.vaultId, gen),
      ),
    );
    const out = (list as { id: string }[]).map((it, i) => ({ id: it.id, seq: res[i]?.results[0]?.seq ?? null }));
    const added = out.filter((o) => o.seq !== null).length;
    if (added) await audit(c, accountId, "item_put");
    if (!added) {
      // nothing went in: tell the client why, as PUT does (key changed → reload and write again)
      const kg = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(v.vaultId).first<{ key_gen: number }>();
      if ((kg?.key_gen ?? 0) !== gen) return c.json({ error: "vault key changed", key_gen: kg?.key_gen ?? 0 }, 409);
    }
    return c.json({ items: out });
  });

  // 監査 T-09: the earlier versions of one item, newest first, as ciphertext (each bound to its revision).
  // Only those under the vault's current key: older ones are dropped at a rotation anyway.
  app.get("/api/items/:id/history", requireSession, async (c) => {
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid item id" }, 400);
    const v = await vaultAccess(c, false);
    if ("res" in v) return v.res;
    const { results } = await c.env.DB.prepare(
      `SELECT revision, wrapped_ik, body, saved_at FROM item_history
       WHERE vault_id = ?1 AND id = ?2 AND key_gen = (SELECT key_gen FROM vault WHERE id = ?1) AND saved_at >= ?3
       ORDER BY revision DESC LIMIT ?4`,
    )
      .bind(v.vaultId, id, Date.now() - ITEM_HISTORY_MS, ITEM_HISTORY_MAX)
      .all<{ revision: number; wrapped_ik: string; body: string; saved_at: number }>();
    return c.json({ id, versions: results });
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
         WHERE vault_id = ? AND id = ? AND revision = ? AND deleted_at IS NULL AND trashed_at IS ${toTrash ? "NULL" : "NOT NULL"} AND ${KEY_GEN_IS} RETURNING seq`,
      )
        .bind(v.vaultId, accountId, b!.wrapped_ik as string, b!.body as string, now, toTrash ? now : null, v.vaultId, id, expected, v.vaultId, gen)
        .run<{ seq: number }>();
      if (!res.meta.changes) return conflict(c, v.vaultId, id, gen);
      await audit(c, accountId, toTrash ? "item_trash" : "item_restore");
      return c.json({ id, revision: expected + 1, trashed: toTrash, seq: res.results[0]?.seq });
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
       WHERE vault_id = ?2 AND id = ?3 AND revision = ?4 AND deleted_at IS NULL AND trashed_at IS NOT NULL RETURNING seq`,
    )
      .bind(Date.now(), v.vaultId, id, expected, accountId)
      .run<{ seq: number }>();
    if (!res.meta.changes) {
      const live = await c.env.DB.prepare("SELECT revision FROM item WHERE vault_id = ? AND id = ? AND deleted_at IS NULL AND trashed_at IS NULL")
        .bind(v.vaultId, id)
        .first<{ revision: number }>();
      if (live) return c.json({ error: "trash first", revision: live.revision }, 409);
      return conflict(c, v.vaultId, id);
    }
    // deleted for good: its earlier versions go too
    await c.env.DB.prepare("DELETE FROM item_history WHERE vault_id = ? AND id = ?").bind(v.vaultId, id).run();
    // The item's files go with it (R2 object, then row; the daily sweep retries a failure).
    if (c.env.FILES) await removeItemAttachments(c.env.DB, c.env.FILES, v.vaultId, id);
    await audit(c, accountId, "item_delete");
    return c.json({ id, revision: expected + 1, deleted: true, seq: res.results[0]?.seq });
  });

  /**
   * 監査 T-10: a writer stores the vault manifest it signed (packages/core/src/manifest.ts). The
   * server cannot check the MAC; it keeps the manifest only for the vault's current max seq and
   * key_gen and never lowers the seq, so a manifest always names one exact state. 409: another
   * write came first (the client catches up and signs again).
   */
  app.put("/api/manifest", requireSession, async (c) => {
    const b = await json(c);
    const seq = b?.seq;
    const keyGen = b?.key_gen;
    if (
      !Number.isSafeInteger(seq) ||
      (seq as number) < 0 ||
      !Number.isSafeInteger(keyGen) ||
      (keyGen as number) < 0 ||
      typeof b?.hash !== "string" ||
      !/^[0-9a-f]{64}$/.test(b.hash) ||
      typeof b?.mac !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(b.mac)
    ) {
      return c.json({ error: "invalid request" }, 400);
    }
    const v = await vaultAccess(c, true);
    if ("res" in v) return v.res;
    const res = await c.env.DB.prepare(
      `INSERT INTO vault_manifest (vault_id, seq, key_gen, hash, mac, updated_at)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6
       WHERE ?2 = (SELECT COALESCE(MAX(seq), 0) FROM item WHERE vault_id = ?1) AND ?3 = (SELECT key_gen FROM vault WHERE id = ?1)
       ON CONFLICT(vault_id) DO UPDATE SET seq = excluded.seq, key_gen = excluded.key_gen, hash = excluded.hash, mac = excluded.mac,
         updated_at = excluded.updated_at
       WHERE excluded.seq >= vault_manifest.seq`,
    )
      .bind(v.vaultId, seq, keyGen, b.hash, b.mac, Date.now())
      .run();
    if (!res.meta.changes) {
      const cur = await c.env.DB.prepare("SELECT COALESCE(MAX(seq), 0) AS seq, (SELECT key_gen FROM vault WHERE id = ?1) AS key_gen FROM item WHERE vault_id = ?1")
        .bind(v.vaultId)
        .first<{ seq: number; key_gen: number }>();
      return c.json({ error: "vault moved on", seq: cur?.seq ?? 0, key_gen: cur?.key_gen ?? 0 }, 409);
    }
    return c.json({ vault_id: v.vaultId, seq });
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
    if (res.meta.changes) await db.prepare("DELETE FROM item_history WHERE vault_id = ? AND id = ?").bind(r.vault_id, r.id).run();
    n += res.meta.changes;
  }
  return n;
}

/** 監査 T-09, daily cron: earlier versions older than ITEM_HISTORY_MS go. Returns how many. */
export async function purgeHistory(db: D1Database, now = Date.now()): Promise<number> {
  const r = await db.prepare("DELETE FROM item_history WHERE saved_at < ?").bind(now - ITEM_HISTORY_MS).run();
  return r.meta.changes;
}
