// Alias domains an account may use: the server's own, or one listed active in user_domain.
// The table stays empty on a server that does not add users' own domains.

/** A registrable-looking domain: labels of a-z0-9-, at least one dot, no trailing dot. */
export const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function normDomain(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const d = v.trim().toLowerCase().replace(/\.$/, "");
  return DOMAIN_RE.test(d) ? d : null;
}

/** The alias domain `domain` may be used by `accountId`: the server's own, or an active domain the account owns. */
export async function aliasDomainFor(db: D1Database, serverDomain: string, accountId: string, requested: unknown): Promise<string | null> {
  if (requested === undefined || requested === null || requested === "") return serverDomain || null;
  const d = normDomain(requested);
  if (!d) return null;
  if (serverDomain && d === serverDomain.toLowerCase()) return d;
  const r = await db.prepare("SELECT 1 AS x FROM user_domain WHERE domain = ? AND account_id = ? AND status = 'active'").bind(d, accountId).first();
  return r ? d : null;
}

/** For incoming mail: is `domain` an active user domain? */
export async function isActiveUserDomain(db: D1Database, domain: string): Promise<boolean> {
  return !!(await db.prepare("SELECT 1 AS x FROM user_domain WHERE domain = ? AND status = 'active'").bind(domain).first());
}
