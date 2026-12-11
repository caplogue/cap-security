// ---------- ready-made relayed aliases ----------
// Creating an Email Routing rule takes a call to the Cloudflare API, which is the slow part of
// making an alias. With per-address routing the server keeps addresses (stockTarget) whose rule
// already exists (alias_stock): a new alias takes one of them at random, and the stock is filled
// again in the background (after each take, when the settings are read, and by the daily cron).
// A stock address belongs to nobody: mail to it finds no alias row and is refused like any unknown address.

import { generateAliasLocal } from "@cap/core/alias";
import type { Config } from "./config.ts";
import { pickAliasDomain } from "./aliaspool.ts";
import { addAliasRoute } from "./routing.ts";
import { retiredHash } from "./aliasretired.ts";

// How many addresses are kept ready grows with the number of accounts: more people make more
// aliases at the same moment, and a take is refilled only afterwards. One address per
// ACCOUNTS_PER_STOCK accounts, never fewer than STOCK_MIN nor more than STOCK_MAX.
// Stock addresses take room in the pool's subdomains like any alias; a full pool stops the fill.
/** addresses kept ready at the least */
export const STOCK_MIN = 20;
/** addresses kept ready at the most */
export const STOCK_MAX = 1000;
/** one more ready address for every this many accounts */
export const ACCOUNTS_PER_STOCK = 20;
/** rules made at once while filling */
const PARALLEL = 5;
/** at most this many rules per refill after a request (waitUntil has about 30 s); the cron fills the rest */
export const REQUEST_FILL_MAX = 20;

/** The stock size for this many accounts. */
export function stockTarget(accounts: number): number {
  return Math.min(STOCK_MAX, Math.max(STOCK_MIN, Math.ceil(accounts / ACCOUNTS_PER_STOCK)));
}

/** How many addresses are ready and how many should be. One round trip. */
export async function stockLevel(db: D1Database): Promise<{ have: number; target: number }> {
  const r = await db
    .prepare("SELECT (SELECT COUNT(*) FROM alias_stock) AS have, (SELECT COUNT(*) FROM account) AS accounts")
    .first<{ have: number; accounts: number }>();
  return { have: r?.have ?? 0, target: stockTarget(r?.accounts ?? 0) };
}

/** Takes one ready address at random, or null when the stock is empty (or not in use). */
export async function takeStock(db: D1Database, cfg: Config): Promise<{ address: string; ruleId: string } | null> {
  if (!cfg.aliasRouting) return null;
  // One round trip. An address already in use (should not happen) is not taken; its rule belongs to that alias.
  const row = await db
    .prepare(
      `DELETE FROM alias_stock WHERE address = (
         SELECT address FROM alias_stock WHERE address NOT IN (SELECT address FROM alias) ORDER BY random() LIMIT 1
       ) RETURNING address, route_rule_id`,
    )
    .first<{ address: string; route_rule_id: string }>();
  return row ? { address: row.address, ruleId: row.route_rule_id } : null;
}

/** Puts a taken address back (the request that took it was refused). */
export async function giveBackStock(db: D1Database, stock: { address: string; ruleId: string }) {
  await db
    .prepare("INSERT INTO alias_stock (address, route_rule_id, created_at) VALUES (?, ?, ?) ON CONFLICT(address) DO NOTHING")
    .bind(stock.address, stock.ruleId, Date.now())
    .run();
}

/**
 * Fills the stock up to its target (stockTarget), adding at most `max` addresses in this call.
 * Returns how many addresses were added.
 */
export async function fillStock(db: D1Database, cfg: Config, fetchFn: typeof fetch = fetch, max = STOCK_MAX): Promise<number> {
  if (!cfg.aliasRouting) return 0;
  const rc = cfg.aliasRouting;
  let added = 0;
  const { target } = await stockLevel(db);
  for (let round = 0; round < Math.ceil(Math.min(target, max) / PARALLEL) + 1; round++) {
    const have = (await db.prepare("SELECT COUNT(*) AS n FROM alias_stock").first<{ n: number }>())?.n ?? 0;
    const need = Math.min(PARALLEL, target - have, max - added);
    if (need <= 0) break;
    // Domains are picked one after another (counting this round's picks), so a subdomain is not overfilled.
    const pending = new Map<string, number>();
    const domains: string[] = [];
    for (let i = 0; i < need; i++) {
      const domain = await pickAliasDomain(db, cfg, fetchFn, undefined, pending);
      if (!domain) break;
      pending.set(domain, (pending.get(domain) ?? 0) + 1);
      domains.push(domain);
    }
    const made = await Promise.all(
      domains.map(async (domain) => {
        const address = `${generateAliasLocal()}@${domain}`;
        // In use, or retired (its account was deleted: src/aliasretired.ts).
        const clash = await db
          .prepare("SELECT 1 AS x FROM alias WHERE address = ?1 UNION ALL SELECT 1 FROM alias_retired WHERE hash = ?2")
          .bind(address, await retiredHash(address))
          .first();
        if (clash) return 0;
        try {
          const ruleId = await addAliasRoute(rc, address, fetchFn);
          await db
            .prepare("INSERT INTO alias_stock (address, route_rule_id, created_at) VALUES (?, ?, ?) ON CONFLICT(address) DO NOTHING")
            .bind(address, ruleId, Date.now())
            .run();
          return 1;
        } catch (e) {
          console.error(`alias stock: ${String(e)}`);
          return 0;
        }
      }),
    );
    const n = made.reduce((a: number, b: number) => a + b, 0);
    added += n;
    if (n === 0) break; // the pool is full or the API refuses: try again later
  }
  return added;
}

/** Fills the stock in the background when it is short. */
export function topUpStock(ctx: { waitUntil(p: Promise<unknown>): void }, db: D1Database, cfg: Config) {
  if (!cfg.aliasRouting) return;
  ctx.waitUntil(
    stockLevel(db)
      .then((l) => (l.have < l.target ? fillStock(db, cfg, fetch, REQUEST_FILL_MAX) : 0))
      .catch((e) => console.error(`alias stock: ${String(e)}`)),
  );
}
