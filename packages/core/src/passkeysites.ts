// Sites that accept passkeys (#1671): the security check lists items that still sign in with a password
// on a site that could use a passkey. The list comes from 2factorauth/passkeys (passkeys.2fa.directory,
// CC BY 4.0: the screen shows the credit). The server fetches it once a day and hands the whole list to
// every client; matching an item's URL against it happens on the device, so no item URL leaves it.
import { registrableDomain } from "./leak.ts";

export const PASSKEY_SITES_URL = "https://passkeys-api.2fa.directory/v1/all.json";
/** Shown wherever the list is used (CC BY 4.0 asks for the source and the licence). */
export const PASSKEY_SITES_CREDIT = {
  text: "Passkey support data: 2factorauth/passkeys",
  url: "https://passkeys.2fa.directory/",
  license: "CC BY 4.0",
  licenseUrl: "https://creativecommons.org/licenses/by/4.0/",
} as const;

export interface PasskeySite {
  /** the site lets you sign in with a passkey alone */
  login: boolean;
  /** the site takes a passkey as the second step */
  mfa: boolean;
  /** the site's page on setting up a passkey (https only) */
  doc?: string;
}

/** domain → what the site supports */
export type PasskeySites = Record<string, PasskeySite>;

const MAX_SITES = 50_000;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;

function httpsUrl(v: unknown): string | undefined {
  if (typeof v !== "string" || v.length > 2048) return undefined;
  try {
    const u = new URL(v);
    return u.protocol === "https:" ? u.toString() : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The upstream file ({ "<domain>": { passwordless?: "allowed", mfa?: "allowed", documentation?, … } })
 * → only the sites that accept passkeys, with only what the check needs, keys sorted (so the same
 * upstream content always gives the same text). Entries that only ask a site to add passkeys are dropped.
 */
export function normalizePasskeySites(raw: unknown): PasskeySites {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("the passkey site list is not an object");
  const out: PasskeySites = {};
  let n = 0;
  for (const domain of Object.keys(raw as object).sort()) {
    const v = (raw as Record<string, unknown>)[domain];
    if (!v || typeof v !== "object") continue;
    const e = v as Record<string, unknown>;
    const login = e.passwordless === "allowed";
    const mfa = e.mfa === "allowed";
    if (!login && !mfa) continue;
    const d = domain.trim().toLowerCase();
    if (!DOMAIN_RE.test(d)) continue;
    if (++n > MAX_SITES) throw new Error("the passkey site list is too long");
    const doc = httpsUrl(e.documentation);
    out[d] = { login, mfa, ...(doc ? { doc } : {}) };
  }
  return out;
}

/** Index by registrable domain, for matching many items at once. */
export function indexPasskeySites(sites: PasskeySites): Map<string, [string, PasskeySite][]> {
  const m = new Map<string, [string, PasskeySite][]>();
  for (const [d, s] of Object.entries(sites)) {
    const r = registrableDomain(d);
    if (!r) continue;
    m.set(r, [...(m.get(r) ?? []), [d, s]]);
  }
  return m;
}

function hostOf(url: string): string | null {
  const s = url.trim();
  if (!s) return null;
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * The entry for an item's URL: same registrable domain (passkeys are bound to the site, and a site's
 * passkey works across its subdomains). The entry for the exact host wins, then the registrable domain
 * itself, then any other subdomain entry. Null when the site is not listed.
 */
export function passkeySiteFor(url: string | undefined | null, index: Map<string, [string, PasskeySite][]>): { domain: string; site: PasskeySite } | null {
  const host = url ? hostOf(url) : null;
  if (!host) return null;
  const reg = registrableDomain(host);
  if (!reg) return null;
  const cands = index.get(reg);
  if (!cands?.length) return null;
  const pick = cands.find(([d]) => d === host) ?? cands.find(([d]) => d === reg) ?? cands.find(([d]) => host.endsWith(`.${d}`)) ?? cands[0]!;
  return { domain: pick[0], site: pick[1] };
}

export interface PasskeyCandidate {
  id: string;
  title: string;
  url?: string;
  password?: string;
  hasPasskey: boolean;
}

export interface PasskeyOffer {
  id: string;
  title: string;
  domain: string;
  login: boolean;
  mfa: boolean;
  doc?: string;
}

/** Items with a password and no passkey, on a site that accepts passkeys (sorted by title). Runs on the device. */
export function passkeyOffers(items: PasskeyCandidate[], sites: PasskeySites): PasskeyOffer[] {
  const index = indexPasskeySites(sites);
  const out: PasskeyOffer[] = [];
  for (const it of items) {
    if (it.hasPasskey || !it.password) continue;
    const hit = passkeySiteFor(it.url, index);
    if (!hit) continue;
    out.push({ id: it.id, title: it.title, domain: hit.domain, login: hit.site.login, mfa: hit.site.mfa, ...(hit.site.doc ? { doc: hit.site.doc } : {}) });
  }
  return out.sort((a, b) => a.title.localeCompare(b.title));
}
