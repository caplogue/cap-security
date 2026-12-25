// #3352: a sign-in's answer can carry what the app asks for right after it. After the session is made the app
// used to send GET /api/vaults, GET /api/account and one GET /api/sync per vault, one after the other, each a
// round trip from the device. With the optional body field `include` (any of "vaults", "sync", "status") the
// answer of the sign-in carries them as `first`:
//
//   first.vaults         the body of GET /api/vaults
//   first.status         the body of GET /api/account
//   first.sync[<vault>]  the body of GET /api/sync?vault=<vault>&since=0&trash=1 (its first page), or
//                        { vault_id, next: 0 } when the vault did not fit (POLICY.firstSyncRows /
//                        firstSyncVaults): the app then reads it the usual way, from cursor 0
//
// Nothing new is readable: each part is made by the function its GET uses, for the account that just signed
// in, and only if that kind of session may call that GET (http.ts refusedFor, what requireSession asks) and,
// per vault, only through the vault's own access check (vaultAccessOf). Without `include` the answer is what
// it was. A second step that is still open, and a failure, carry nothing. If reading a part fails it is left
// out: the sign-in itself already went through.
import { POLICY } from "./config.ts";
import { type C, kdfOf, refusedFor, type SessionKind } from "./http.ts";
import { UNVERIFIED_TTL_MS } from "./emailcheck.ts";
import { syncBody, SYNC_PAGE_ROWS } from "./routes/items.ts";
import { vaultAccessOf, vaultsBody } from "./routes/vaults.ts";

const PARTS = ["vaults", "sync", "status"] as const;
type Part = (typeof PARTS)[number];

/** The parts asked for: the known names of a short list of strings, anything else is ignored. */
export const includeOf = (v: unknown): Part[] => (Array.isArray(v) && v.length <= 8 ? PARTS.filter((p) => v.includes(p)) : []);

/** The answer of GET /api/account for an account (null: no such account). Also a sign-in's `first.status`. */
export async function accountBody(c: C, accountId: string) {
  const row = await c.env.DB.prepare(
    "SELECT id, email, kdf_m, kdf_t, kdf_p, wrapped_vk, public_key, wrapped_private_key, email_verified_at, created_at, key_only FROM account WHERE id = ?",
  )
    .bind(accountId)
    .first<{ id: string; email: string; kdf_m: number; kdf_t: number; kdf_p: number; wrapped_vk: string; public_key: string | null; wrapped_private_key: string | null; email_verified_at: number | null; created_at: number; key_only: number }>();
  if (!row) return null;
  const proven = row.email_verified_at !== null;
  return {
    account_id: row.id,
    email: row.email,
    kdf: kdfOf(row),
    wrapped_vk: row.wrapped_vk,
    public_key: row.public_key,
    wrapped_private_key: row.wrapped_private_key,
    email_verified: proven,
    // #1656: wrapped_vk is "" while this is true (the master password alone opens nothing)
    key_only: row.key_only === 1,
    // unproven accounts are removed at this time (emailcheck.ts purgeUnverified)
    ...(proven ? {} : { email_verify_by: row.created_at + UNVERIFIED_TTL_MS }),
  };
}

type First = { vaults?: unknown; status?: unknown; sync?: Record<string, unknown> };

async function firstOf(c: C, who: SessionKind, parts: Part[]): Promise<First> {
  const may = async (path: string) => (await refusedFor(c, who, "GET", path)) === null;
  const out: First = {};
  const status = parts.includes("status") && (await may("/api/account")) ? accountBody(c, who.accountId) : null;
  const list = (parts.includes("vaults") || parts.includes("sync")) && (await may("/api/vaults")) ? await vaultsBody(c, who.accountId) : null;
  if (list && parts.includes("vaults")) out.vaults = list;
  if (list && parts.includes("sync") && (await may("/api/sync"))) {
    const ids = (list.vaults as { id: string }[]).map((v) => v.id);
    // how many rows each vault's first page would have, to see what fits before anything is read
    const { results } = await c.env.DB.prepare("SELECT vault_id, COUNT(*) AS n FROM item WHERE vault_id IN (SELECT value FROM json_each(?)) GROUP BY vault_id")
      .bind(JSON.stringify(ids))
      .all<{ vault_id: string; n: number }>();
    const rows = new Map(results.map((r) => [r.vault_id, Math.min(r.n, SYNC_PAGE_ROWS)]));
    let left: number = POLICY.firstSyncRows;
    const read: string[] = [];
    for (const id of ids) {
      const n = rows.get(id) ?? 0;
      if (read.length < POLICY.firstSyncVaults && n <= left) {
        read.push(id);
        left -= n;
      }
    }
    const pages = await Promise.all(
      read.map(async (id) => {
        // the vault's own check, as GET /api/sync makes it (a refusal is audited there the same way)
        const v = await vaultAccessOf(c, who.accountId, id, false);
        return "res" in v ? null : syncBody(c, v.vaultId, 0, true);
      }),
    );
    out.sync = {};
    for (const id of ids) {
      const i = read.indexOf(id);
      if (i < 0) out.sync[id] = { vault_id: id, next: 0 };
      else if (pages[i]) out.sync[id] = pages[i];
    }
  }
  const st = await status;
  if (st) out.status = st;
  return out;
}

/**
 * `body` (the answer of a sign-in whose session is made) with `first` added when the request asked for it.
 * `include` = the request's body field; `who` = the session that was just made.
 */
export async function withFirst<T extends object>(c: C, body: T, include: unknown, who: SessionKind): Promise<T | (T & { first: First })> {
  const parts = includeOf(include);
  if (!parts.length) return body;
  try {
    const first = await firstOf(c, who, parts);
    return Object.keys(first).length ? { ...body, first } : body;
  } catch (e) {
    console.error("sign-in first", String((e as Error)?.message ?? e).slice(0, 200));
    return body;
  }
}
