// Email Routing → Worker: per-site aliases (v0.3) and leak signals (v0.4).
//
// Cloudflare Email Routing sends mail for ALIAS_DOMAIN to `email()` below:
// through a catch-all rule "Send to a Worker" (apex domains), or through one
// literal rule per alias that the server creates (subdomains; routing.ts). The decision logic is in pure
// functions so it can be tested without a mail server; only `handleEmail`
// touches D1 and the message object.
//
// What is stored per message: the alias, the From-header DOMAIN, the SPF /
// DKIM / DMARC results and what was done. Never the sender's local part, the
// subject or the body.
import { ALIAS_LOCAL_RE } from "@cap/core/alias";
import { espOf, normHost, registrableDomain } from "@cap/core/leak";
import { forwardDomainOfIntake, isActiveUserDomain, recipientsAt } from "./userdomain.ts";
import { isServerAliasDomain } from "./aliaspool.ts";
import { loadConfig, type Env } from "./config.ts";
import { RELAY_MAX_BYTES, rewriteForRelay, sendRaw } from "./relay.ts";
import { edition } from "./edition.ts";
import type { RelayGate } from "./self.ts";

/**
 * Email Routing prepends one Authentication-Results header with this
 * authserv-id. Headers with any other id were written by the sender (or
 * anyone on the way) and are ignored.
 */
export const TRUSTED_AUTHSERV_ID = "mx.cloudflare.net";

/** Distinct sender domains tracked per alias; later ones are counted as "(other)". */
export const MAX_SENDER_DOMAINS = 200;
/** Message log rows kept per alias. */
export const MAX_MESSAGES_PER_ALIAS = 200;
export const OTHER_DOMAIN = "(other)";

/** One text for unknown, disabled and unconfigured aliases: rejections do not tell them apart. */
export const REJECT_REASON = "5.1.1 mailbox unavailable";

export interface AuthResults {
  spf: string | null;
  /** domain of smtp.mailfrom when SPF passed */
  spfDomain: string | null;
  /** "pass" if any DKIM signature passed, else the first result */
  dkim: string | null;
  /** d= (or the domain of i=) of every passing DKIM signature */
  dkimDomains: string[];
  dmarc: string | null;
  /** header.from of the DMARC result, when given */
  dmarcFrom: string | null;
}

const domainOf = (v: string | undefined): string | null => {
  if (!v) return null;
  const at = v.lastIndexOf("@");
  return normHost(at >= 0 ? v.slice(at + 1) : v);
};

/**
 * Parses the trusted Authentication-Results header (RFC 8601). `header` is
 * what `Headers.get()` returns: several headers of the same name come joined
 * with ", ", and only the first one (prepended by Email Routing) is read.
 * Returns null when the first header is missing or was not written by
 * `trusted`.
 */
export function parseAuthResults(header: string | null | undefined, trusted = TRUSTED_AUTHSERV_ID): AuthResults | null {
  if (!header) return null;
  // Drop RFC 5322 comments, then cut at the start of the next joined header
  // (", <authserv-id>;").
  const clean = header.replace(/\([^()]*\)/g, " ");
  const first = clean.split(/,\s*(?=[A-Za-z0-9.-]+(?:\s+\d+)?\s*;)/)[0]!;
  const parts = first.split(";").map((p) => p.trim());
  const id = (parts[0] ?? "").split(/\s+/)[0]!.toLowerCase();
  if (id !== trusted.toLowerCase()) return null;
  const out: AuthResults = { spf: null, spfDomain: null, dkim: null, dkimDomains: [], dmarc: null, dmarcFrom: null };
  for (const p of parts.slice(1)) {
    const tokens = p.split(/\s+/).filter(Boolean);
    const m = /^([a-z-]+)=([a-z]+)$/i.exec(tokens[0] ?? "");
    if (!m) continue;
    const method = m[1]!.toLowerCase();
    const result = m[2]!.toLowerCase();
    const props: Record<string, string> = {};
    for (const t of tokens.slice(1)) {
      const kv = /^([a-z]+\.[a-z-]+)=(.+)$/i.exec(t);
      if (kv) props[kv[1]!.toLowerCase()] = kv[2]!.replace(/^"|"$/g, "");
    }
    if (method === "spf" && out.spf === null) {
      out.spf = result;
      if (result === "pass") out.spfDomain = domainOf(props["smtp.mailfrom"] ?? props["smtp.helo"]);
    } else if (method === "dkim") {
      if (out.dkim !== "pass") out.dkim = result === "pass" || out.dkim === null ? result : out.dkim;
      const d = domainOf(props["header.d"] ?? props["header.i"]);
      if (result === "pass" && d) out.dkimDomains.push(d);
    } else if (method === "dmarc" && out.dmarc === null) {
      out.dmarc = result;
      out.dmarcFrom = domainOf(props["header.from"]);
    }
  }
  return out;
}

const ADDR_SEP = /[\s,;<>]/;
/**
 * The first run of characters other than space , ; < > that has an "@" with something on both
 * sides — what /[^\s,;<>]+@[^\s,;<>]+/.exec(s)?.[0] finds, in one pass (ASVS V1.3.12: that regex
 * is quadratic on a long run without a usable "@").
 */
export function firstAddressToken(s: string): string {
  let i = 0;
  while (i < s.length) {
    if (ADDR_SEP.test(s[i]!)) {
      i++;
      continue;
    }
    const start = i;
    let at = false;
    while (i < s.length && !ADDR_SEP.test(s[i]!)) {
      if (s[i] === "@" && i > start && i + 1 < s.length && !ADDR_SEP.test(s[i + 1]!)) at = true;
      i++;
    }
    if (at) return s.slice(start, i);
  }
  return "";
}

/** The domain of the From header's (first) address, lower-cased. */
export function fromDomain(fromHeader: string | null | undefined): string | null {
  if (!fromHeader) return null;
  const s = fromHeader.replace(/"(?:[^"\\]|\\.)*"/g, '""'); // a display name may contain "@" or "<"
  const angle = /<([^<>]*)>/.exec(s);
  const addr = angle ? angle[1]! : firstAddressToken(s);
  const at = addr.lastIndexOf("@");
  return at > 0 ? normHost(addr.slice(at + 1)) : null;
}

export type SenderAuth = "verified" | "esp" | "none";

/**
 * How far the From domain can be trusted:
 * - "verified": DMARC passed for it, or a passing DKIM signature / SPF
 *   mail-from is from the same registrable domain;
 * - "esp": only a known email service provider authenticated the message
 *   ("sent on behalf of"); the From domain itself is unproven;
 * - "none": nothing ties the message to the From domain (possibly forged).
 */
export function assessSender(from: string | null, auth: AuthResults | null): { auth: SenderAuth; via: string | null } {
  const via =
    auth?.dkimDomains.map((d) => espOf(d)).find((e) => e !== null) ?? (auth?.spfDomain ? espOf(auth.spfDomain) : null) ?? null;
  const reg = from ? registrableDomain(from) : null;
  if (!auth || !reg) return { auth: "none", via };
  const same = (d: string | null) => d !== null && registrableDomain(d) === reg;
  if (auth.dmarc === "pass" && (auth.dmarcFrom === null || same(auth.dmarcFrom))) return { auth: "verified", via };
  if (auth.dkimDomains.some(same)) return { auth: "verified", via };
  if (auth.spf === "pass" && same(auth.spfDomain)) return { auth: "verified", via };
  return { auth: via ? "esp" : "none", via };
}

/** The alias address a message was sent to, or null if it cannot be one of ours. */
export function aliasAddressOf(to: string, aliasDomain: string): string | null {
  if (!aliasDomain) return null;
  const a = to.trim().toLowerCase();
  const at = a.lastIndexOf("@");
  if (at <= 0) return null;
  const local = a.slice(0, at);
  if (a.slice(at + 1) !== aliasDomain.toLowerCase() || !ALIAS_LOCAL_RE.test(local)) return null;
  return a;
}

/** Cloud edition: an address on a user's own active domain (src/userdomain.ts), or null. */
async function userDomainAddress(db: D1Database, to: string): Promise<string | null> {
  const a = to.trim().toLowerCase();
  const at = a.lastIndexOf("@");
  if (at <= 0) return null;
  const domain = a.slice(at + 1);
  if (!aliasAddressOf(a, domain)) return null;
  return (await isActiveUserDomain(db, domain)) ? a : null;
}

export interface AliasRoute {
  id: string;
  account_id?: string;
  disabled_at: number | null;
  /** the account's alias_destination */
  destination: string | null;
  /** when the user proved they own the destination (relay mode needs it) */
  verified?: number | null;
}

export interface MessageFacts {
  domain: string | null;
  auth: SenderAuth;
  via: string | null;
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
}

export type EmailPlan =
  | { action: "reject"; reason: string; record: MessageFacts | null }
  | { action: "forward"; to: string; record: MessageFacts; headers: Record<string, string> };

/**
 * Decides what to do with one message. Pure: `route` is the alias row (null
 * if the address is unknown), `fromHeader` / `authHeader` the raw headers.
 */
export function planEmail(
  route: AliasRoute | null,
  fromHeader: string | null,
  authHeader: string | null,
  /** relay mode: only an inbox the user proved is theirs may receive */
  requireVerified = false,
): EmailPlan {
  if (!route) return { action: "reject", reason: REJECT_REASON, record: null };
  const auth = parseAuthResults(authHeader);
  const domain = fromDomain(fromHeader);
  const sender = assessSender(domain, auth);
  const record: MessageFacts = { domain, ...sender, spf: auth?.spf ?? null, dkim: auth?.dkim ?? null, dmarc: auth?.dmarc ?? null };
  if (route.disabled_at !== null || !route.destination) return { action: "reject", reason: REJECT_REASON, record };
  if (requireVerified && !route.verified) return { action: "reject", reason: REJECT_REASON, record };
  return {
    action: "forward",
    to: route.destination,
    record,
    // Only X- headers survive forward(). Lets the user filter in their inbox.
    headers: { "X-CAP-Alias": "1", "X-CAP-Sender-Auth": sender.auth },
  };
}

/** Writes the message to the log and the per-domain counters, in one batch. */
export async function recordMessage(db: D1Database, aliasId: string, facts: MessageFacts, action: string, now: number): Promise<void> {
  const stmts: D1PreparedStatement[] = [
    db
      .prepare("INSERT INTO alias_message (alias_id, at, domain, auth, spf, dkim, dmarc, action) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(aliasId, now, facts.domain, facts.auth, facts.spf, facts.dkim, facts.dmarc, action),
    db
      .prepare(
        `DELETE FROM alias_message WHERE alias_id = ?1 AND id <=
           (SELECT id FROM alias_message WHERE alias_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)`,
      )
      .bind(aliasId, MAX_MESSAGES_PER_ALIAS),
  ];
  if (facts.domain) {
    // Past the cap, new domains share one "(other)" row so a flood of sender
    // domains cannot grow the table without bound.
    const known = await db
      .prepare("SELECT (SELECT COUNT(*) FROM alias_sender WHERE alias_id = ?1) AS n, (SELECT 1 FROM alias_sender WHERE alias_id = ?1 AND domain = ?2) AS hit")
      .bind(aliasId, facts.domain)
      .first<{ n: number; hit: number | null }>();
    const domain = known?.hit || (known?.n ?? 0) < MAX_SENDER_DOMAINS ? facts.domain : OTHER_DOMAIN;
    const v = facts.auth === "verified" ? 1 : 0;
    const e = facts.auth === "esp" ? 1 : 0;
    stmts.push(
      db
        .prepare(
          `INSERT INTO alias_sender (alias_id, domain, count, verified, esp, via, first_seen, last_seen)
           VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?6)
           ON CONFLICT(alias_id, domain) DO UPDATE SET
             count = count + 1, verified = verified + ?3, esp = esp + ?4, last_seen = ?6,
             via = CASE WHEN ?5 IS NULL OR instr(',' || COALESCE(via, '') || ',', ',' || ?5 || ',') > 0 THEN via
                        WHEN via IS NULL THEN ?5 ELSE via || ',' || ?5 END`,
        )
        .bind(aliasId, domain, v, e, facts.via, now),
    );
  }
  await db.batch(stmts);
}

/** UTC month key of `ms`, e.g. "2026-12". */
export const monthKey = (ms: number) => new Date(ms).toISOString().slice(0, 7);

/** Pure: a sender a lapsed account still receives from: its domain wrote to the alias before the plan ended, and is authenticated. */
export function lapsedSenderOk(facts: MessageFacts, knownBefore: boolean): boolean {
  return !!facts.domain && facts.domain !== OTHER_DOMAIN && facts.auth !== "none" && knownBefore;
}

/**
 * A lapsed account's message: the sender must be known from before `since`, and one of the month's
 * `perMonth` slots is taken (atomically). Returns the month key of the slot, or null = refuse.
 */
async function takeLapsedSlot(db: D1Database, aliasId: string, accountId: string, facts: MessageFacts, since: number, perMonth: number, now: number): Promise<string | null> {
  if (!facts.domain) return null;
  const known = await db
    .prepare("SELECT 1 AS x FROM alias_sender WHERE alias_id = ? AND domain = ? AND first_seen < ?")
    .bind(aliasId, facts.domain, since)
    .first();
  if (!lapsedSenderOk(facts, !!known)) return null;
  const month = monthKey(now);
  const r = await db
    .prepare(
      `INSERT INTO alias_lapsed_use (account_id, month, n) VALUES (?1, ?2, 1)
       ON CONFLICT(account_id, month) DO UPDATE SET n = n + 1 WHERE n < ?3 RETURNING n`,
    )
    .bind(accountId, month, perMonth)
    .first<{ n: number }>();
  return r ? month : null;
}

async function giveBackLapsedSlot(db: D1Database, accountId: string, month: string) {
  await db.prepare("UPDATE alias_lapsed_use SET n = MAX(n - 1, 0) WHERE account_id = ? AND month = ?").bind(accountId, month).run();
}

/** The Worker `email` handler. */
export async function handleEmail(message: ForwardableEmailMessage, env: Env): Promise<void> {
  const cfg = loadConfig(env);
  const lookup = (address: string) =>
    env.DB.prepare(
      "SELECT al.id, al.account_id, al.disabled_at, a.alias_destination AS destination, a.alias_destination_verified_at AS verified FROM alias al JOIN account a ON a.id = al.account_id WHERE al.address = ? AND al.kind = 'relay'",
    )
      .bind(address)
      .first<AliasRoute>();
  const toDomain = message.to.slice(message.to.lastIndexOf("@") + 1).toLowerCase();
  const serverDomain = (d: string) => isServerAliasDomain(cfg, d);
  const address = (serverDomain(toDomain) ? aliasAddressOf(message.to, toDomain) : null) ?? (await userDomainAddress(env.DB, message.to));
  let route = address ? await lookup(address) : null;
  if (!address) {
    // A forward domain's catch-all, forwarded by the user's own mail provider to fwd-<token>@ALIAS_DOMAIN:
    // the alias is the recipient named in the headers (src/userdomain.ts).
    const fwd = await forwardDomainOfIntake(env.DB, message.to, serverDomain);
    if (fwd) {
      for (const a of recipientsAt(message.headers, fwd)) {
        if (!aliasAddressOf(a, fwd)) continue;
        route = await lookup(a);
        if (route) break;
      }
      await env.DB.prepare("UPDATE forward_domain SET last_mail_at = ? WHERE domain = ?").bind(Date.now(), fwd).run();
    }
  }
  const plan = planEmail(route, message.headers.get("from"), message.headers.get("authentication-results"), cfg.relay !== null);
  const now = Date.now();
  if (plan.action === "reject") {
    message.setReject(plan.reason);
    if (route && plan.record) await recordMessage(env.DB, route.id, plan.record, "rejected", now);
    return;
  }
  // The account's paid plan has ended: known senders only, a few a month, then nothing (cloud edition).
  const gate: RelayGate = route!.account_id && edition.relayGate ? await edition.relayGate(env.DB, cfg, route!.account_id, now) : { state: "full" };
  let slot: string | null = null;
  if (gate.state !== "full") {
    slot = gate.state === "lapsed" ? await takeLapsedSlot(env.DB, route!.id, route!.account_id!, plan.record, gate.since, gate.perMonth, now) : null;
    if (!slot) {
      message.setReject(REJECT_REASON);
      await recordMessage(env.DB, route!.id, plan.record, "rejected", now);
      return;
    }
  }
  const giveBack = () => (slot ? giveBackLapsedSlot(env.DB, route!.account_id!, slot) : Promise.resolve());
  if (cfg.relay) {
    // Re-sent from our own sender through Email Sending (src/relay.ts).
    if (message.rawSize > RELAY_MAX_BYTES) {
      message.setReject("5.3.4 message too big");
      await giveBack();
      await recordMessage(env.DB, route!.id, plan.record, "rejected", now);
      return;
    }
    try {
      const raw = new Uint8Array(await new Response(message.raw).arrayBuffer());
      const out = rewriteForRelay(raw, { sender: cfg.relay.from, senderAuth: plan.headers["X-CAP-Sender-Auth"]! });
      if (!out) {
        message.setReject("5.6.0 malformed message");
        await giveBack();
        await recordMessage(env.DB, route!.id, plan.record, "rejected", now);
        return;
      }
      await sendRaw(env, cfg.relay, plan.to, out);
      await recordMessage(env.DB, route!.id, plan.record, "forwarded", now);
    } catch (err) {
      console.error("alias relay failed", err);
      await giveBack();
      await recordMessage(env.DB, route!.id, plan.record, "failed", now);
      message.setReject("4.4.0 destination unavailable");
    }
    return;
  }
  try {
    await message.forward(plan.to, new Headers(plan.headers));
    await recordMessage(env.DB, route!.id, plan.record, "forwarded", now);
  } catch (err) {
    // Typically: the destination is not a verified address in Email Routing.
    console.error("alias forward failed", err);
    await giveBack();
    await recordMessage(env.DB, route!.id, plan.record, "failed", now);
    message.setReject("4.4.0 destination unavailable");
  }
}
