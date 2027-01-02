// ---------- the alias-domain pool ----------
// Email Routing allows about 200 literal rules per domain and a catch-all only on a zone's apex.
// When ALIAS_POOL_SIZE is set, ALIAS_DOMAIN is a base (e.g. example.com) and relayed aliases live on
// one-letter subdomains of it: a.example.com, b.example.com, … Each subdomain takes ALIAS_POOL_SIZE
// addresses (150 leaves room under the limit); the next one is turned on in Email Routing when the
// previous one is full. Letters in ALIAS_POOL_SKIP (e.g. one a test server uses) are never handed out.
// Intake addresses of forward domains (src/cloud/forward.ts) take a place in the pool too.
// ALIAS_DOMAIN may name several bases (comma-separated); each base's rules go in its own zone.
// A new address goes on a random subdomain with room among the first POOL_SPREAD letters of every
// base (a..h, minus skipped letters), so addresses do not all share one domain. Only when all of
// those are full does the next band of letters (i..p, …) open, again at random.

import type { Config } from "./config.ts";
import { enableRoutingSubdomain } from "./routing.ts";
import { out } from "./outbound.ts";
import { randomBelow } from "./util.ts";

export interface PoolConfig {
  /** addresses per subdomain */
  size: number;
  /** letters never used */
  skip: string[];
}

export const POOL_LETTERS = "abcdefghijklmnopqrstuvwxyz".split("");
/** letters per band chosen from at random (a..h) */
export const POOL_SPREAD = 8;
const ONE_LABEL = /^([a-z])\.(.+)$/;

type PoolCfg = Pick<Config, "aliasDomain" | "aliasPool"> & { aliasDomains?: string[] };

/** The base alias domains (ALIAS_DOMAIN may list several). */
export const aliasBases = (cfg: Pick<Config, "aliasDomain"> & { aliasDomains?: string[] }): string[] =>
  cfg.aliasDomains && cfg.aliasDomains.length > 0 ? cfg.aliasDomains : cfg.aliasDomain ? [cfg.aliasDomain.toLowerCase()] : [];

/** Pure: is `domain` one of the server's own alias domains (a base, or with a pool any letter subdomain of one)? */
export function isServerAliasDomain(cfg: PoolCfg, domain: string): boolean {
  const bases = aliasBases(cfg);
  if (bases.length === 0) return false;
  const d = domain.trim().toLowerCase();
  if (!cfg.aliasPool) return bases.includes(d);
  const m = ONE_LABEL.exec(d);
  return !!m && bases.includes(m[2]!);
}

/** Pure: is `domain` a base alias domain or under one (users may not add these as their own)? */
export function underServerAliasDomain(cfg: Pick<Config, "aliasDomain"> & { aliasDomains?: string[] }, domain: string): boolean {
  const d = domain.trim().toLowerCase();
  return aliasBases(cfg).some((b) => d === b || d.endsWith(`.${b}`));
}

/** Pure: is the address on one of the server's alias domains? */
export const onServerAliasDomain = (cfg: PoolCfg, address: string) => {
  const at = address.lastIndexOf("@");
  return at > 0 && isServerAliasDomain(cfg, address.slice(at + 1));
};

/** Places taken per alias domain: relayed aliases, forward-domain intakes and ready-made addresses (src/aliasstock.ts). */
async function usage(db: D1Database): Promise<Map<string, number>> {
  const { results } = await db
    .prepare(
      `SELECT d, COUNT(*) AS n FROM (
         SELECT substr(address, instr(address, '@') + 1) AS d FROM alias WHERE kind = 'relay'
         UNION ALL SELECT substr(intake, instr(intake, '@') + 1) FROM forward_domain WHERE intake IS NOT NULL
         UNION ALL SELECT substr(address, instr(address, '@') + 1) FROM alias_stock
       ) GROUP BY d`,
    )
    .all<{ d: string; n: number }>();
  return new Map(results.map((r) => [r.d, r.n]));
}

/**
 * Whether a base domain exists in the public DNS. A domain just bought (a zone still pending, a .jp not yet
 * delegated) answers NXDOMAIN: no address is handed out under it, since mail to it would bounce.
 * Only a definite NXDOMAIN says no; a DoH error does not block the pool.
 */
export async function baseIsLive(base: string, fetchFn: typeof fetch = fetch): Promise<boolean> {
  try {
    const r = await out("doh", { fetch: fetchFn })(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(base)}&type=NS`, {
      headers: { accept: "application/dns-json" },
    });
    if (!r.ok) return true;
    const j = (await r.json()) as { Status?: number };
    return j.Status !== 3;
  } catch {
    return true;
  }
}

/**
 * The domain a new relayed alias (or intake) goes on: a base (at random) without a pool, else a random
 * letter subdomain with room (see above), turned on in Email Routing the first time it is used.
 * null = every subdomain is full, or the next one could not be turned on (logged).
 */
export async function pickAliasDomain(
  db: D1Database,
  cfg: Config,
  fetchFn: typeof fetch = fetch,
  /** a uniform integer in [0, n) */
  random: (n: number) => number = randomBelow,
  /** addresses picked but not stored yet (filling the stock picks several before storing any) */
  pending?: Map<string, number>,
): Promise<string | null> {
  const bases = aliasBases(cfg);
  if (bases.length === 0) return null;
  if (!cfg.aliasPool || !cfg.aliasRouting) return bases[random(bases.length)]!;
  const used = await usage(db);
  for (const [d, n] of pending ?? []) used.set(d, (used.get(d) ?? 0) + n);
  const live = new Map<string, boolean>();
  for (let band = 0; band < POOL_LETTERS.length; band += POOL_SPREAD) {
    const letters = POOL_LETTERS.slice(band, band + POOL_SPREAD).filter((l) => !cfg.aliasPool!.skip.includes(l));
    const room = letters.flatMap((l) => bases.map((b) => `${l}.${b}`)).filter((d) => (used.get(d) ?? 0) < cfg.aliasPool!.size);
    // Random order; a subdomain that cannot be turned on is skipped for this call.
    while (room.length > 0) {
      const d = room.splice(random(room.length), 1)[0]!;
      const ready = await db.prepare("SELECT 1 AS x FROM alias_pool WHERE domain = ?").bind(d).first();
      if (!ready) {
        const base = d.slice(2);
        if (!live.has(base)) live.set(base, await baseIsLive(base, fetchFn));
        if (!live.get(base)) {
          console.error(`alias pool: ${base} is not in the DNS yet; ${d} not used`);
          continue;
        }
        try {
          await enableRoutingSubdomain(cfg.aliasRouting, d, fetchFn);
        } catch (e) {
          console.error(`alias pool: ${d}: ${String(e)}`);
          continue;
        }
        await db.prepare("INSERT INTO alias_pool (domain, created_at) VALUES (?, ?) ON CONFLICT(domain) DO NOTHING").bind(d, Date.now()).run();
      }
      return d;
    }
  }
  console.error("alias pool: every subdomain is full or could not be turned on");
  return null;
}
