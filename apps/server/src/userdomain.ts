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
  const r = await db
    .prepare(
      `SELECT 1 AS x FROM user_domain WHERE domain = ?1 AND account_id = ?2 AND status = 'active'
       UNION ALL SELECT 1 FROM forward_domain WHERE domain = ?1 AND account_id = ?2 AND status = 'active' LIMIT 1`,
    )
    .bind(d, accountId)
    .first();
  return r ? d : null;
}

/** Is `domain` one whose mail reaches this server (an active user or forward domain)? */
export async function isActiveUserDomain(db: D1Database, domain: string): Promise<boolean> {
  return !!(await db
    .prepare("SELECT 1 AS x FROM user_domain WHERE domain = ?1 AND status = 'active' UNION ALL SELECT 1 FROM forward_domain WHERE domain = ?1 AND status = 'active' LIMIT 1")
    .bind(domain)
    .first());
}

/** Local part of the intake address of a forward domain: fwd-<16 hex>. */
export const INTAKE_RE = /^fwd-([0-9a-f]{16})$/;
export const intakeAddress = (token: string, aliasDomain: string) => `fwd-${token}@${aliasDomain.toLowerCase()}`;
/** The TXT record that proves a forward domain: name and value. */
export const forwardTxt = (domain: string, token: string) => ({ name: `_cap-security.${domain}`, value: `cap-security-verify=${token}` });

/**
 * Mail sent to an intake address: the active forward domain of the token, or null.
 * The alias itself is found in the message's recipient headers (src/email.ts).
 */
export async function forwardDomainOfIntake(db: D1Database, to: string, isServerDomain: (d: string) => boolean): Promise<string | null> {
  const a = to.trim().toLowerCase();
  const at = a.lastIndexOf("@");
  if (at <= 0 || !isServerDomain(a.slice(at + 1))) return null;
  const m = INTAKE_RE.exec(a.slice(0, at));
  if (!m) return null;
  // A routed intake is stored whole (it lives on one pool subdomain); an older one is fwd-<token>@ALIAS_DOMAIN.
  const r = await db
    .prepare("SELECT domain FROM forward_domain WHERE status = 'active' AND (intake = ?1 OR (intake IS NULL AND token = ?2))")
    .bind(a, m[1])
    .first<{ domain: string }>();
  return r?.domain ?? null;
}

const LOCAL_CH = /[a-z0-9._%+-]/i;
const DOMAIN_CH = /[a-z0-9.-]/i;
/**
 * Every match of /[a-z0-9._%+-]+@[a-z0-9.-]+/gi, left to right, in one pass (ASVS V1.3.12: the
 * regex rescans a long run of address characters with no "@" after it from every start).
 */
export function addressRuns(s: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < s.length) {
    if (!LOCAL_CH.test(s[i]!)) {
      i++;
      continue;
    }
    const start = i;
    while (i < s.length && LOCAL_CH.test(s[i]!)) i++;
    if (s[i] === "@" && i + 1 < s.length && DOMAIN_CH.test(s[i + 1]!)) {
      let e = i + 1;
      while (e < s.length && DOMAIN_CH.test(s[e]!)) e++;
      out.push(s.slice(start, e));
      i = e;
    }
  }
  return out;
}

/**
 * Pure: the addresses at `domain` named in recipient headers, in header order
 * (Delivered-To / X-Original-To first: a forwarder that keeps them names the real recipient).
 */
export function recipientsAt(headers: { get(name: string): string | null }, domain: string): string[] {
  const out: string[] = [];
  for (const h of ["x-original-to", "delivered-to", "x-forwarded-to", "to", "cc"]) {
    for (const m of addressRuns(headers.get(h) ?? "")) {
      const a = m.toLowerCase().replace(/\.$/, "");
      if (a.endsWith(`@${domain}`) && !out.includes(a)) out.push(a);
    }
  }
  return out;
}
