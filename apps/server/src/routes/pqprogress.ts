// ---------- the move of shared vaults to post-quantum seals, counted (#3640, PQ_MIGRATION.md §2) ----------
// A shared vault goes through three steps on its way off X25519-only seals:
//   1. keys     every member holds both key pairs (account.public_key_v2 is set: an app from #1759 on)
//   2. rotated  every member's copy of the vault key is an X-Wing seal ("x2."): the owner pressed
//               "Re-protect" (POST /api/vaults/:id/rotate) after step 1
//   3. v1_off   the vault takes no v1 seal any more (vault.v1_off, #1765: two people or more, all on x2)
// and service accounts made before #1818 hold no X-Wing key at all: they must be made again.
// This only counts. The server holds no vault key, so it never rotates anything itself; the owner does.
// The owner sees their own shared vaults (ids only: names are encrypted on the device); the operator
// sees totals, never a vault id, a name or anything in a vault.

import { type Hono } from "hono";
import { type App, requireAdmin, requireSession } from "../http.ts";

/** Where a shared vault stands. "waiting" = step 1 not done (some member's app has no post-quantum key yet). */
export type PqStage = "waiting" | "keys" | "rotated" | "v1_off";
export const PQ_STAGES: readonly PqStage[] = ["waiting", "keys", "rotated", "v1_off"];

/** What one shared vault's row says (counts over its members). */
export interface PqRow {
  v1_off: number;
  /** members (people and service accounts) without an X-Wing public key */
  no_v2_key: number;
  /** members whose copy of the vault key is not an "x2." seal */
  v1_seals: number;
}

/** The furthest step a vault has reached; each step needs the one before it. */
export function pqStage(r: PqRow): PqStage {
  if (r.v1_off) return "v1_off";
  if (r.no_v2_key > 0) return "waiting";
  if (r.v1_seals > 0) return "keys";
  return "rotated";
}

/** Per shared vault: its id, v1_off and the two counts. ?1 = an owner's account id, or NULL for every vault. */
export const PQ_VAULTS_SQL = `SELECT v.id, v.v1_off,
    (SELECT COUNT(*) FROM vault_member m JOIN account a ON a.id = m.account_id WHERE m.vault_id = v.id AND a.service_owner IS NULL) AS people,
    (SELECT COUNT(*) FROM vault_member m JOIN account a ON a.id = m.account_id WHERE m.vault_id = v.id AND a.public_key_v2 IS NULL) AS no_v2_key,
    (SELECT COUNT(*) FROM vault_member m WHERE m.vault_id = v.id
       AND (m.wrapped_vault_key IS NULL OR substr(m.wrapped_vault_key, 1, 3) <> 'x2.')) AS v1_seals
  FROM vault v
  WHERE v.kind = 'shared'
    AND (?1 IS NULL OR EXISTS (SELECT 1 FROM vault_member o WHERE o.vault_id = v.id AND o.account_id = ?1 AND o.role = 'owner'))
  ORDER BY v.created_at, v.id`;

/** Service accounts made before #1818 (no X-Wing key). ?1 = their maker, or NULL for all. */
export const PQ_OLD_SA_SQL = `SELECT COUNT(*) AS n FROM account
  WHERE service_owner IS NOT NULL AND public_key_v2 IS NULL AND (?1 IS NULL OR service_owner = ?1)`;

type VaultRow = PqRow & { id: string; people: number };

/** Totals by stage (every stage present, 0 when none). */
export function tally(rows: readonly PqRow[]): Record<PqStage, number> {
  const t = Object.fromEntries(PQ_STAGES.map((s) => [s, 0])) as Record<PqStage, number>;
  for (const r of rows) t[pqStage(r)]++;
  return t;
}

export function pqProgressRoutes(app: Hono<App>) {
  /** The caller's own shared vaults (owner only) with their step, and their own pre-#1818 service accounts. */
  app.get("/api/account/pq", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const [vaults, sa, acct] = await c.env.DB.batch<Record<string, unknown>>([
      c.env.DB.prepare(PQ_VAULTS_SQL).bind(me),
      c.env.DB.prepare(PQ_OLD_SA_SQL).bind(me),
      c.env.DB.prepare("SELECT public_key_v2 IS NOT NULL AS pq FROM account WHERE id = ?").bind(me),
    ]);
    const rows = vaults!.results as unknown as VaultRow[];
    return c.json({
      my_key_v2: !!(acct!.results[0] as { pq?: number } | undefined)?.pq,
      vaults: rows.map((r) => ({ id: r.id, stage: pqStage(r), people: r.people, no_v2_key: r.no_v2_key, v1_seals: r.v1_seals })),
      stages: tally(rows),
      old_service_accounts: (sa!.results[0] as { n: number } | undefined)?.n ?? 0,
    });
  });

  /** Operator: totals only (no vault id, no account, nothing from inside a vault). */
  app.get("/api/admin/pq", requireAdmin("accounts"), async (c) => {
    const [vaults, sa, people] = await c.env.DB.batch<Record<string, unknown>>([
      c.env.DB.prepare(PQ_VAULTS_SQL).bind(null),
      c.env.DB.prepare(PQ_OLD_SA_SQL).bind(null),
      c.env.DB.prepare(
        `SELECT COUNT(*) AS n, COALESCE(SUM(public_key_v2 IS NULL), 0) AS old FROM account WHERE service_owner IS NULL AND public_key IS NOT NULL`,
      ),
    ]);
    const rows = vaults!.results as unknown as VaultRow[];
    const p = people!.results[0] as { n: number; old: number } | undefined;
    return c.json({
      shared_vaults: rows.length,
      stages: tally(rows),
      old_service_accounts: (sa!.results[0] as { n: number } | undefined)?.n ?? 0,
      people_with_keys: p?.n ?? 0,
      people_without_v2_key: p?.old ?? 0,
    });
  });
}
