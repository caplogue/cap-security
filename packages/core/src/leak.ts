// Leak signals for per-site email aliases. Pure functions, no I/O.
//
// An alias is created for one site. Mail to it from a domain that is not that
// site's means the address was passed on (sold, leaked, breached). The server
// only knows sender domains; the site lives in the encrypted item, so the
// precise check runs on the client. The server-side check (MCP leak_report)
// uses the first authenticated sender as a stand-in for the site.

import { PSL_RULES } from "./psl-data.ts";

/**
 * The Public Suffix List (both sections, as browsers use it), parsed on first
 * use. Regenerate with `node scripts/psl.mjs`. The private section matters
 * here: on `github.io`, `pages.dev`, `myshopify.com`, `*.kawasaki.jp`, ...
 * every name below the suffix has a different owner, so two of them must
 * never be treated as one site.
 */
let PSL: { rules: Set<string>; wild: Set<string>; except: Set<string> } | null = null;
function psl() {
  if (PSL) return PSL;
  const rules = new Set<string>();
  const wild = new Set<string>();
  const except = new Set<string>();
  for (const r of PSL_RULES.split("\n")) {
    if (!r) continue;
    if (r.startsWith("!")) except.add(r.slice(1));
    else if (r.startsWith("*.")) wild.add(r.slice(2));
    else rules.add(r);
  }
  return (PSL = { rules, wild, except });
}

/** Number of labels of the public suffix of `labels` (the PSL algorithm). */
function suffixLength(labels: string[]): number {
  const { rules, wild, except } = psl();
  for (let i = 0; i < labels.length; i++) {
    const name = labels.slice(i).join(".");
    // an exception rule wins: its suffix is the rule minus its first label
    if (except.has(name)) return labels.length - i - 1;
    if (rules.has(name)) return labels.length - i;
    if (i + 1 < labels.length && wild.has(labels.slice(i + 1).join("."))) return labels.length - i;
  }
  return 1; // the implicit "*" rule: an unlisted TLD is a suffix
}

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

/** Lower-cased host, or null if `s` is not a plausible DNS name. */
export function normHost(s: string): string | null {
  const h = s.trim().toLowerCase().replace(/\.$/, "");
  return HOST_RE.test(h) ? h : null;
}

/**
 * The registrable domain ("eTLD+1") of a host: `mail.shop.example.co.uk` →
 * `example.co.uk`. Returns null for invalid hosts and bare suffixes.
 */
export function registrableDomain(host: string): string | null {
  const h = normHost(host);
  if (!h) return null;
  const labels = h.split(".");
  const n = suffixLength(labels);
  return labels.length > n ? labels.slice(-(n + 1)).join(".") : null;
}

/**
 * The site an item stands for: the registrable domain of its URL. Accepts
 * bare hosts ("example.com") as well as URLs. Null when there is no usable host.
 */
export function siteOf(url: string | undefined | null): string | null {
  if (!url) return null;
  const s = url.trim();
  if (!s) return null;
  let host: string;
  try {
    host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`).hostname;
  } catch {
    return null;
  }
  return registrableDomain(host);
}

/**
 * Email service providers that send for many unrelated brands. A DKIM
 * signature from one of these says "this ESP sent it", not "the From domain
 * sent it". Keys are registrable domains of the DKIM `d=` / envelope sender.
 */
export const ESP_DOMAINS: Readonly<Record<string, string>> = {
  "sendgrid.net": "SendGrid",
  "sendgrid.info": "SendGrid",
  "amazonses.com": "Amazon SES",
  "mcsv.net": "Mailchimp",
  "mcdlv.net": "Mailchimp",
  "rsgsv.net": "Mailchimp",
  "mailchimpapp.net": "Mailchimp",
  "mandrillapp.com": "Mailchimp Transactional",
  "mailgun.org": "Mailgun",
  "mailgun.net": "Mailgun",
  "sparkpostmail.com": "SparkPost",
  "mtasv.net": "Postmark",
  "postmarkapp.com": "Postmark",
  "sendinblue.com": "Brevo",
  "brevo.com": "Brevo",
  "exacttarget.com": "Salesforce Marketing Cloud",
  "hubspotemail.net": "HubSpot",
  "hs-email.net": "HubSpot",
  "klaviyomail.com": "Klaviyo",
  "ctctcdn.com": "Constant Contact",
  "constantcontact.com": "Constant Contact",
  "createsend.com": "Campaign Monitor",
  "cmail19.com": "Campaign Monitor",
  "cmail20.com": "Campaign Monitor",
  "mailjet.com": "Mailjet",
  "smtp2go.com": "SMTP2GO",
  "zendesk.com": "Zendesk",
  "intercom-mail.com": "Intercom",
  "customeriomail.com": "Customer.io",
  "mktomail.com": "Marketo",
  "bnc3.com": "Braze",
};

/** The ESP name if `domain` (any host) belongs to a known ESP, else null. */
export function espOf(domain: string | null | undefined): string | null {
  const r = domain ? registrableDomain(domain) : null;
  return (r && ESP_DOMAINS[r]) || null;
}

/** What the server records per sender domain of one alias. */
export interface SenderStat {
  /** From-header domain (not the envelope sender). */
  domain: string;
  /** messages seen from this domain */
  count: number;
  /** messages whose From domain was authenticated (DMARC pass, or DKIM/SPF aligned with it) */
  verified: number;
  /** messages authenticated only by a known ESP's signature ("sent on behalf of") */
  esp: number;
  first_seen: number;
  last_seen: number;
  /** ESP names seen for this domain */
  via?: string[];
}

export type SenderVerdict =
  /** the site itself (same registrable domain, subdomains included) */
  | "expected"
  /** an unrelated domain, and the mail really came from it */
  | "leak"
  /** an unrelated domain, authenticated only through a shared ESP */
  | "possible_leak"
  /** no authentication tied to the From domain: may be spoofed, ignored */
  | "unverified"
  /** no site to compare with */
  | "unknown";

export interface SenderFinding {
  domain: string;
  verdict: SenderVerdict;
  count: number;
  via: string[];
}

export interface LeakReport {
  /** registrable domain the senders were compared with */
  site: string | null;
  /** true when `site` was guessed from the first authenticated sender (server side) */
  guessed: boolean;
  findings: SenderFinding[];
  /** any finding is "leak" */
  leaked: boolean;
}

/**
 * Compares the sender domains of one alias with its site.
 *
 * `site` is the item's URL (or bare host). Pass null when the site is not
 * known (the server never knows it): the registrable domain of the earliest
 * sender that authenticated its own From domain is used instead, and the
 * report says `guessed: true`.
 *
 * Only authenticated senders can raise a leak. Anyone can put any From
 * address on a message; a sender that did not pass DMARC/aligned DKIM/SPF is
 * reported as "unverified" and never as a leak, so a forged From cannot fake
 * one. ESP-only authentication gives "possible_leak": the ESP vouches for its
 * customer account, not for the From domain.
 */
export function classifySenders(site: string | null, senders: readonly SenderStat[]): LeakReport {
  let base = site ? siteOf(site) : null;
  let guessed = false;
  if (!site) {
    const first = senders
      .filter((s) => s.verified > 0 && registrableDomain(s.domain))
      .sort((a, b) => a.first_seen - b.first_seen || a.domain.localeCompare(b.domain))[0];
    base = first ? registrableDomain(first.domain) : null;
    guessed = base !== null;
  }
  const findings = senders
    .map((s): SenderFinding => {
      const reg = registrableDomain(s.domain);
      const via = s.via ?? [];
      let verdict: SenderVerdict;
      if (!base) verdict = "unknown";
      else if (reg && reg === base) verdict = "expected";
      else if (s.verified > 0) verdict = "leak";
      else if (s.esp > 0) verdict = "possible_leak";
      else verdict = "unverified";
      return { domain: s.domain, verdict, count: s.count, via };
    })
    .sort((a, b) => RANK[a.verdict] - RANK[b.verdict] || b.count - a.count || a.domain.localeCompare(b.domain));
  return { site: base, guessed, findings, leaked: findings.some((f) => f.verdict === "leak") };
}

const RANK: Record<SenderVerdict, number> = { leak: 0, possible_leak: 1, unverified: 2, unknown: 3, expected: 4 };
