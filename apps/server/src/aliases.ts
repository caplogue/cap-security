// Alias rows and the counts the remote MCP may see. Shared by the session API
// (index.ts) and the MCP endpoint (mcp.ts). No route handling here.
import { ALIAS_LOCAL_RE, COMMITMENT_RE } from "@cap/core/alias";
import { newId, toHex } from "@cap/core/encoding";
import type { SenderStat } from "@cap/core/leak";
import { POLICY } from "./config.ts";
import { addAliasRoute, type RoutingConfig } from "./routing.ts";
import { retiredHash } from "./aliasretired.ts";

export interface AliasRow {
  id: string;
  address: string;
  /** "relay" = forwarded by this server; "own" = on the user's own mail, never seen here */
  kind: "relay" | "own";
  created_at: number;
  disabled_at: number | null;
  bound: boolean;
  messages: number;
  last_message_at: number | null;
  senders: SenderStat[];
}

export type CreateAliasResult =
  | { ok: true; id: string; address: string; bound: boolean }
  | { ok: false; status: 400 | 409 | 429 | 502; error: string };

/**
 * Inserts an alias `<local>@<domain>`. `commitment` is the client's
 * SHA-256(alias ∥ site ∥ nonce); null creates an unbound alias whose stored
 * commitment is random (bound = 0), so every row looks the same.
 */
export async function insertAlias(
  db: D1Database,
  accountId: string,
  local: unknown,
  commitment: unknown,
  domain: string,
  routing: RoutingConfig | null = null,
  fetchFn: typeof fetch = fetch,
): Promise<CreateAliasResult> {
  if (typeof local !== "string" || !ALIAS_LOCAL_RE.test(local)) return { ok: false, status: 400, error: "invalid alias" };
  if (commitment !== undefined && commitment !== null && (typeof commitment !== "string" || !COMMITMENT_RE.test(commitment)))
    return { ok: false, status: 400, error: "invalid commitment" };
  const n = await db.prepare("SELECT COUNT(*) AS n FROM alias WHERE account_id = ?").bind(accountId).first<{ n: number }>();
  if ((n?.n ?? 0) >= POLICY.maxAliasesPerAccount) return { ok: false, status: 429, error: "too many aliases" };
  const bound = typeof commitment === "string";
  const id = newId();
  const address = `${local}@${domain.toLowerCase()}`;
  const stored = bound ? commitment : toHex(crypto.getRandomValues(new Uint8Array(32)));
  // A retired address (its account was deleted) answers like one in use: nobody may take it again.
  const res = await db
    .prepare(
      `INSERT INTO alias (id, account_id, address, commitment, created_at, disabled_at, bound)
       SELECT ?, ?, ?, ?, ?, NULL, ? WHERE NOT EXISTS (SELECT 1 FROM alias_retired WHERE hash = ?)
       ON CONFLICT(address) DO NOTHING`,
    )
    .bind(id, accountId, address, stored, Date.now(), bound ? 1 : 0, await retiredHash(address))
    .run();
  if (!res.meta.changes) return { ok: false, status: 409, error: "alias already exists" };
  if (routing) {
    // No rule = mail to the alias would bounce. Do not hand out a dead address.
    try {
      const ruleId = await addAliasRoute(routing, address, fetchFn);
      await db.prepare("UPDATE alias SET route_rule_id = ? WHERE id = ?").bind(ruleId, id).run();
    } catch (e) {
      console.error(String(e));
      await db.prepare("DELETE FROM alias WHERE id = ?").bind(id).run();
      return { ok: false, status: 502, error: "alias routing failed" };
    }
  }
  return { ok: true, id, address, bound };
}

/**
 * Inserts an alias on a ready-made address whose routing rule already exists (src/aliasstock.ts).
 * On any refusal the address goes back to the stock, so its rule is not lost.
 */
export async function insertStockAlias(
  db: D1Database,
  accountId: string,
  commitment: unknown,
  stock: { address: string; ruleId: string },
): Promise<CreateAliasResult> {
  const giveBack = () =>
    db
      .prepare("INSERT INTO alias_stock (address, route_rule_id, created_at) VALUES (?, ?, ?) ON CONFLICT(address) DO NOTHING")
      .bind(stock.address, stock.ruleId, Date.now())
      .run();
  if (commitment !== undefined && commitment !== null && (typeof commitment !== "string" || !COMMITMENT_RE.test(commitment))) {
    await giveBack();
    return { ok: false, status: 400, error: "invalid commitment" };
  }
  const bound = typeof commitment === "string";
  const id = newId();
  const stored = bound ? commitment : toHex(crypto.getRandomValues(new Uint8Array(32)));
  // One round trip: the per-account limit is checked inside the INSERT.
  const res = await db
    .prepare(
      `INSERT INTO alias (id, account_id, address, commitment, created_at, disabled_at, bound, route_rule_id)
       SELECT ?, ?, ?, ?, ?, NULL, ?, ? WHERE (SELECT COUNT(*) FROM alias WHERE account_id = ?) < ?
       ON CONFLICT(address) DO NOTHING`,
    )
    .bind(id, accountId, stock.address, stored, Date.now(), bound ? 1 : 0, stock.ruleId, accountId, POLICY.maxAliasesPerAccount)
    .run();
  if (!res.meta.changes) {
    const taken = await db.prepare("SELECT 1 AS x FROM alias WHERE address = ?").bind(stock.address).first();
    if (taken) return { ok: false, status: 409, error: "alias already exists" };
    await giveBack();
    return { ok: false, status: 429, error: "too many aliases" };
  }
  return { ok: true, id, address: stock.address, bound };
}

/** Pure: an address the app may hand out as an "own" alias: `base+tag@domain` or `tag@domain`, tag = ALIAS_LOCAL_RE. */
export function ownAliasAddress(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const a = v.trim().toLowerCase();
  const m = /^(?:([a-z0-9._-]{1,64})\+)?([a-z0-9.]+)@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})$/.exec(a);
  if (!m || !ALIAS_LOCAL_RE.test(m[2]!) || a.length > 254) return null;
  return a;
}

/**
 * Remembers an "own" alias (a paid plan where plans are sold): the address is the user's own mail
 * (plus-addressing or their own catch-all), so nothing is routed and no mail reaches us.
 * `blocked` = domains whose mail does reach this server (they need a relay alias instead).
 */
export async function insertOwnAlias(
  db: D1Database,
  accountId: string,
  address: unknown,
  commitment: unknown,
  blocked: (domain: string) => Promise<boolean>,
): Promise<CreateAliasResult> {
  const a = ownAliasAddress(address);
  if (!a) return { ok: false, status: 400, error: "invalid alias" };
  if (commitment !== undefined && commitment !== null && (typeof commitment !== "string" || !COMMITMENT_RE.test(commitment)))
    return { ok: false, status: 400, error: "invalid commitment" };
  if (await blocked(a.slice(a.lastIndexOf("@") + 1))) return { ok: false, status: 400, error: "domain is forwarded here" };
  const n = await db.prepare("SELECT COUNT(*) AS n FROM alias WHERE account_id = ?").bind(accountId).first<{ n: number }>();
  if ((n?.n ?? 0) >= POLICY.maxAliasesPerAccount) return { ok: false, status: 429, error: "too many aliases" };
  const bound = typeof commitment === "string";
  const id = newId();
  const stored = bound ? commitment : toHex(crypto.getRandomValues(new Uint8Array(32)));
  const res = await db
    .prepare("INSERT INTO alias (id, account_id, address, commitment, created_at, disabled_at, bound, kind) VALUES (?, ?, ?, ?, ?, NULL, ?, 'own') ON CONFLICT(address) DO NOTHING")
    .bind(id, accountId, a, stored, Date.now(), bound ? 1 : 0)
    .run();
  if (!res.meta.changes) return { ok: false, status: 409, error: "alias already exists" };
  return { ok: true, id, address: a, bound };
}

/** Relayed aliases of an account (the plan's relayAliases limit). */
export async function relayCount(db: D1Database, accountId: string): Promise<number> {
  return (await db.prepare("SELECT COUNT(*) AS n FROM alias WHERE account_id = ? AND kind = 'relay'").bind(accountId).first<{ n: number }>())?.n ?? 0;
}

/** Every alias of an account with its per-domain sender stats. */
export async function listAliases(db: D1Database, accountId: string): Promise<AliasRow[]> {
  const [aliases, senders, msgs] = await db.batch([
    db
      .prepare("SELECT id, address, kind, created_at, disabled_at, bound FROM alias WHERE account_id = ? ORDER BY created_at DESC, id")
      .bind(accountId),
    db
      .prepare(
        `SELECT s.alias_id, s.domain, s.count, s.verified, s.esp, s.via, s.first_seen, s.last_seen
         FROM alias_sender s JOIN alias a ON a.id = s.alias_id WHERE a.account_id = ?`,
      )
      .bind(accountId),
    db
      .prepare(
        `SELECT m.alias_id, COUNT(*) AS n, MAX(m.at) AS last FROM alias_message m JOIN alias a ON a.id = m.alias_id
         WHERE a.account_id = ? GROUP BY m.alias_id`,
      )
      .bind(accountId),
  ]);
  type S = { alias_id: string; domain: string; count: number; verified: number; esp: number; via: string | null; first_seen: number; last_seen: number };
  const byAlias = new Map<string, SenderStat[]>();
  for (const s of senders!.results as S[]) {
    const list = byAlias.get(s.alias_id) ?? [];
    list.push({
      domain: s.domain,
      count: s.count,
      verified: s.verified,
      esp: s.esp,
      first_seen: s.first_seen,
      last_seen: s.last_seen,
      via: s.via ? s.via.split(",") : [],
    });
    byAlias.set(s.alias_id, list);
  }
  const counts = new Map((msgs!.results as { alias_id: string; n: number; last: number }[]).map((m) => [m.alias_id, m]));
  return (aliases!.results as { id: string; address: string; kind: string; created_at: number; disabled_at: number | null; bound: number }[]).map((a) => ({
    id: a.id,
    address: a.address,
    kind: a.kind === "own" ? "own" : "relay",
    created_at: a.created_at,
    disabled_at: a.disabled_at,
    bound: a.bound === 1,
    messages: counts.get(a.id)?.n ?? 0,
    last_message_at: counts.get(a.id)?.last ?? null,
    senders: (byAlias.get(a.id) ?? []).sort((x, y) => x.first_seen - y.first_seen || x.domain.localeCompare(y.domain)),
  }));
}

/** Counts only. Never item contents, titles, ids or URLs. */
export async function vaultHealth(db: D1Database, accountId: string) {
  const r = await db
    .prepare(
      `SELECT
         (SELECT COUNT(*) FROM item WHERE account_id = ?1 AND deleted_at IS NULL) AS items,
         (SELECT COUNT(*) FROM alias WHERE account_id = ?1 AND disabled_at IS NULL) AS aliases_active,
         (SELECT COUNT(*) FROM alias WHERE account_id = ?1 AND disabled_at IS NOT NULL) AS aliases_disabled,
         (SELECT COUNT(*) FROM passkey WHERE account_id = ?1) AS passkeys,
         (SELECT COUNT(*) FROM session WHERE account_id = ?1) AS sessions,
         (SELECT COUNT(*) FROM mcp_token WHERE account_id = ?1) AS mcp_tokens,
         (SELECT recovery_auth_hash IS NOT NULL FROM account WHERE id = ?1) AS recovery_set,
         (SELECT alias_destination IS NOT NULL FROM account WHERE id = ?1) AS alias_destination_set`,
    )
    .bind(accountId)
    .first<Record<string, number>>();
  return {
    items: r?.items ?? 0,
    aliases_active: r?.aliases_active ?? 0,
    aliases_disabled: r?.aliases_disabled ?? 0,
    passkeys: r?.passkeys ?? 0,
    sessions: r?.sessions ?? 0,
    mcp_tokens: r?.mcp_tokens ?? 0,
    recovery_code_set: r?.recovery_set === 1,
    alias_destination_set: r?.alias_destination_set === 1,
  };
}

/**
 * Creates the missing per-alias rules (aliases made before ALIAS_ROUTE_* was
 * set). Stops at the first error so a full rule table is reported once.
 */
export async function syncAliasRoutes(
  db: D1Database,
  routing: RoutingConfig,
  fetchFn: typeof fetch = fetch,
): Promise<{ created: number; pending: number; error: string | null }> {
  const { results } = await db
    .prepare("SELECT id, address FROM alias WHERE route_rule_id IS NULL AND kind = 'relay' ORDER BY created_at")
    .all<{ id: string; address: string }>();
  let created = 0;
  for (const a of results) {
    try {
      const ruleId = await addAliasRoute(routing, a.address, fetchFn);
      await db.prepare("UPDATE alias SET route_rule_id = ? WHERE id = ?").bind(ruleId, a.id).run();
      created++;
    } catch (e) {
      return { created, pending: results.length - created, error: String(e) };
    }
  }
  return { created, pending: 0, error: null };
}
