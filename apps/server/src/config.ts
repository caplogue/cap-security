// The ONLY place that reads environment variables / secrets.
// Every deployment-specific value comes from wrangler.jsonc `vars` or a secret.

import type { RoutingConfig } from "./routing.ts";
import type { PoolConfig } from "./aliaspool.ts";

export interface Env {
  DB: D1Database;
  /** R2 bucket for encrypted file attachments (src/attachments.ts). Unbound = attachments off (404). */
  FILES?: R2Bucket;
  /** Static web vault (apps/web/dist). Optional so the API runs without it. */
  ASSETS?: Fetcher;
  APP_NAME?: string;
  PUBLIC_ORIGIN?: string;
  /** The server's alias domain, or several comma-separated (e.g. "a.example,b.example"); the first is the default. */
  ALIAS_DOMAIN?: string;
  /** Per-alias Email Routing rules (see routing.ts). All three or none. With several ALIAS_DOMAIN, one zone id per domain, same order. */
  ALIAS_ROUTE_ZONE_ID?: string;
  ALIAS_ROUTE_WORKER?: string;
  /** Secret. API token with Zone > Email Routing Rules: Edit. */
  ALIAS_ROUTE_TOKEN?: string;
  /** Alias-domain pool (src/aliaspool.ts): addresses per letter subdomain of ALIAS_DOMAIN, e.g. "150". Needs ALIAS_ROUTE_*. */
  ALIAS_POOL_SIZE?: string;
  /** Letters the pool never uses, comma-separated (e.g. "a" when a test server uses a.<domain>). */
  ALIAS_POOL_SKIP?: string;
  /** Email Sending binding (wrangler "send_email"). With ALIAS_SENDER, alias mail is relayed to any verified inbox (src/relay.ts). */
  SEND?: SendEmail;
  /** Relay sender, an address on a domain onboarded to Email Sending, e.g. "relay@mail.example.com". Unset = forward() (self-hosted). */
  ALIAS_SENDER?: string;
  /** Tests only: a fake relay API instead of the SEND binding. */
  RELAY_API_BASE?: string;
  CENTER_URL?: string;
  SIGNUP?: string;
  PEPPER?: string;
  /** Secret, 32+ characters. Seals the audit log into a keyed chain (src/auditchain.ts). Unset = no chain. */
  AUDIT_KEY?: string;
  /** Audit rows older than this many days are deleted by the daily cron. Unset = kept. */
  AUDIT_RETENTION_DAYS?: string;
  /** The address (ip) of audit rows older than this many days is erased by the daily cron. Unset = kept. */
  AUDIT_IP_DAYS?: string;
  /** Secret. Bearer token for /api/admin/*. Unset = admin API off. */
  ADMIN_TOKEN?: string;
  /** Optional: an https:// address that is POSTed {source, content} when a support request comes in (never the text). */
  SUPPORT_NOTIFY_URL?: string;
  /** Secret. Sent as X-API-Key to SUPPORT_NOTIFY_URL. */
  SUPPORT_NOTIFY_KEY?: string;
  /** /.well-known/security.txt (RFC 9116): where to report a vulnerability in this server, "mailto:…" or "https://…". Unset = no file (404). */
  SECURITY_CONTACT?: string;
  /** With SECURITY_CONTACT: an https:// page with the disclosure policy (optional). */
  SECURITY_POLICY?: string;
  /** With SECURITY_CONTACT: an https:// URL of the OpenPGP key to encrypt reports with (security.txt "Encryption:"). Unset = no line. */
  SECURITY_ENCRYPTION?: string;
  /** The ASCII-armored OpenPGP public key served at /.well-known/pgp-key.txt (point SECURITY_ENCRYPTION there). Unset = 404. */
  SECURITY_PGP_KEY?: string;
  /** /.well-known/apple-app-site-association: the iOS apps (TEAMID.bundle.id, comma-separated) that may use this server's passkeys and passwords. Unset = no file (404). */
  APPLE_APP_IDS?: string;
  /** Tests only: a fake mail API. */
  MAIL_API_BASE?: string;
  /** Secret. Outgoing mail (sign-up check, notices) through a Resend-compatible API. Unset = screen only. */
  MAIL_API_KEY?: string;
  /** Sender of outgoing notices, e.g. "CAP SECURITY <no-reply@example.com>". */
  MAIL_FROM?: string;
  /** Company sign-in (OpenID Connect, src/sso.ts). Issuer URL and client id as vars, the client secret as a secret. All three or none. */
  SSO_ISSUER?: string;
  SSO_CLIENT_ID?: string;
  SSO_CLIENT_SECRET?: string;
  /** "1" = SIGNUP=open accounts prove their email with a mailed link (needs a mailer: ALIAS_SENDER or MAIL_API_KEY). */
  EMAIL_VERIFY?: string;
  /** Cloudflare Turnstile on sign-up (SIGNUP=open): the site key (var) and the secret. Both or neither. */
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  /** Tests only: a fake siteverify endpoint. */
  TURNSTILE_VERIFY_URL?: string;
  /** "1" = every sign-in also needs the company sign-in (passkey-only sign-in is off). */
  SSO_REQUIRED?: string;
  /** Secret. Bearer token for SCIM 2.0 provisioning at /api/scim/v2 (32+ characters). Unset = SCIM off. */
  SCIM_TOKEN?: string;
  /**
   * Onion entrance (docs/onion.md). ONION_RELAY_KEY (secret, 32+ characters) is the header x-cap-relay the
   * relay in front of the hidden service adds: requests carrying it count as one client, "onion", in the
   * rate limits and logs, never as the relay's address. ONION_ORIGIN ("http://vault.<56 letters>.onion",
   * or the bare address when the onion serves only the vault) is announced to Tor Browser with Onion-Location; it needs the key. Both unset = no onion entrance.
   */
  ONION_ORIGIN?: string;
  ONION_RELAY_KEY?: string;
}

// A label in front (vault.<onion>) is allowed: Tor ignores it, and the relay sends the vault's name to the
// vault and the bare address to the public site (deploy/onion/Caddyfile).
export const ONION_ORIGIN_RE = /^http:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)?[a-z2-7]{56}\.onion$/;

export interface SsoConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** every sign-in needs a fresh company sign-in for the same email */
  required: boolean;
}

export interface MailConfig {
  key: string;
  from: string;
  apiBase: string;
}

export interface RelayConfig {
  /** envelope and header sender of relayed mail and of the destination check */
  from: string;
  /** tests only: "" = the SEND binding */
  apiBase: string;
}

export interface TurnstileConfig {
  siteKey: string;
  secret: string;
  verifyUrl: string;
}

/** sso = only people the company's identity provider vouches for (needs SSO_*). */
export type SignupMode = "open" | "invite" | "closed" | "sso";

export interface Config {
  appName: string;
  publicOrigin: string;
  /** The first (default) alias domain; "" = aliases off. */
  aliasDomain: string;
  /** Every alias domain, the first being aliasDomain. Empty when aliases are off. */
  aliasDomains: string[];
  /** null = a catch-all already routes ALIAS_DOMAIN to this Worker. */
  aliasRouting: RoutingConfig | null;
  /** null = every relayed alias is on ALIAS_DOMAIN itself. */
  aliasPool: PoolConfig | null;
  centerUrl: string;
  signup: SignupMode;
  pepper: Uint8Array<ArrayBuffer>;
  /** "" when the admin API is disabled. */
  adminToken: string;
  /** The variables as given. The edition reads its own settings from here (src/edition.ts). */
  raw: Env;
  /** null = no outgoing notice mail (the screen still shows them). */
  mail: MailConfig | null;
  /** null = alias mail goes out with forward() (destinations must be verified in Email Routing). */
  relay: RelayConfig | null;
  /** null = company sign-in is off. */
  sso: SsoConfig | null;
  /** open sign-up must prove the email address (src/emailcheck.ts) */
  verifyEmail: boolean;
  /** null = no Turnstile on sign-up */
  turnstile: TurnstileConfig | null;
  /** "" = SCIM provisioning is off. */
  scimToken: string;
}

export class ConfigError extends Error {}

export function loadConfig(env: Env): Config {
  const pepper = env.PEPPER ?? "";
  if (pepper.length < 32) throw new ConfigError("secret PEPPER is missing or shorter than 32 characters");
  const signup = (env.SIGNUP ?? "closed") as SignupMode;
  if (!["open", "invite", "closed", "sso"].includes(signup)) throw new ConfigError("SIGNUP must be open, invite, closed or sso");
  const sso = parseSso(env);
  if (signup === "sso" && !sso) throw new ConfigError("SIGNUP=sso needs SSO_ISSUER, SSO_CLIENT_ID and secret SSO_CLIENT_SECRET");
  const scimToken = env.SCIM_TOKEN ?? "";
  if (scimToken !== "" && scimToken.length < 32) throw new ConfigError("secret SCIM_TOKEN is shorter than 32 characters");
  const adminToken = env.ADMIN_TOKEN ?? "";
  // Fail closed: a short admin token is a misconfiguration, not "admin off".
  if (adminToken !== "" && adminToken.length < 32) throw new ConfigError("secret ADMIN_TOKEN is shorter than 32 characters");
  const aliasDomains = [...new Set((env.ALIAS_DOMAIN ?? "").split(",").map((x) => x.trim().toLowerCase()).filter((x) => x !== ""))];
  if (aliasDomains.some((d) => !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(d))) throw new ConfigError("ALIAS_DOMAIN looks wrong");
  const route = [env.ALIAS_ROUTE_ZONE_ID ?? "", env.ALIAS_ROUTE_WORKER ?? "", env.ALIAS_ROUTE_TOKEN ?? ""];
  const routeSet = route.filter((v) => v !== "").length;
  if (routeSet !== 0 && routeSet !== 3) {
    throw new ConfigError("ALIAS_ROUTE_ZONE_ID, ALIAS_ROUTE_WORKER and secret ALIAS_ROUTE_TOKEN must be set together");
  }
  let aliasPool: PoolConfig | null = null;
  if (env.ALIAS_POOL_SIZE) {
    const size = Number(env.ALIAS_POOL_SIZE);
    if (!Number.isInteger(size) || size < 1 || size > 190) throw new ConfigError("ALIAS_POOL_SIZE must be a whole number from 1 to 190");
    if (aliasDomains.length === 0 || routeSet !== 3) throw new ConfigError("ALIAS_POOL_SIZE needs ALIAS_DOMAIN and ALIAS_ROUTE_*");
    const skip = (env.ALIAS_POOL_SKIP ?? "").split(",").map((x) => x.trim().toLowerCase()).filter((x) => x !== "");
    if (skip.some((x) => !/^[a-z]$/.test(x))) throw new ConfigError("ALIAS_POOL_SKIP must be single letters, comma-separated");
    aliasPool = { size, skip };
  }
  const zoneIds = route[0]!.split(",").map((x) => x.trim()).filter((x) => x !== "");
  if (routeSet === 3 && aliasDomains.length > 1 && zoneIds.length !== aliasDomains.length) {
    throw new ConfigError("with several ALIAS_DOMAIN, ALIAS_ROUTE_ZONE_ID needs one zone id per domain, in the same order");
  }
  if (routeSet === 3 && aliasDomains.length <= 1 && zoneIds.length !== 1) throw new ConfigError("ALIAS_ROUTE_ZONE_ID must be one zone id");
  const relay = parseRelay(env);
  const mail =
    env.MAIL_API_KEY && env.MAIL_FROM
      ? { key: env.MAIL_API_KEY, from: env.MAIL_FROM, apiBase: env.MAIL_API_BASE || "https://api.resend.com" }
      : null;
  const verifyEmail = env.EMAIL_VERIFY === "1";
  if (verifyEmail && !relay && !mail) throw new ConfigError("EMAIL_VERIFY=1 needs a way to send mail: ALIAS_SENDER (with SEND) or MAIL_API_KEY and MAIL_FROM");
  const ts = [env.TURNSTILE_SITE_KEY ?? "", env.TURNSTILE_SECRET ?? ""];
  if (ts.filter((v) => v !== "").length === 1) throw new ConfigError("TURNSTILE_SITE_KEY and secret TURNSTILE_SECRET must be set together");
  if (ts[0] && !/^[0-9A-Za-z_-]{10,64}$/.test(ts[0])) throw new ConfigError("TURNSTILE_SITE_KEY looks wrong");
  const relayKey = env.ONION_RELAY_KEY ?? "";
  if (relayKey !== "" && relayKey.length < 32) throw new ConfigError("secret ONION_RELAY_KEY is shorter than 32 characters (docs/onion.md: openssl rand -base64 48)");
  // The relay sends the key as a header: a pasted newline or space would never match, and every relayed
  // request would silently count as the relay's own address.
  if (relayKey !== "" && !/^[\x21-\x7e]+$/.test(relayKey)) throw new ConfigError("secret ONION_RELAY_KEY must be printable characters without spaces or line breaks (docs/onion.md)");
  if (env.ONION_ORIGIN) {
    if (!ONION_ORIGIN_RE.test(env.ONION_ORIGIN)) throw new ConfigError("ONION_ORIGIN must look like http://vault.<56 lowercase letters>.onion (or without vault.), with no path or trailing slash (docs/onion.md)");
    if (!relayKey) throw new ConfigError("ONION_ORIGIN needs the secret ONION_RELAY_KEY: put the key in first (docs/onion.md, step 5), then publish the onion");
  }
  return {
    appName: env.APP_NAME || "CAP SECURITY",
    publicOrigin: env.PUBLIC_ORIGIN ?? "",
    aliasDomain: aliasDomains[0] ?? "",
    aliasDomains,
    aliasRouting:
      routeSet === 3
        ? {
            zoneId: zoneIds[0]!,
            worker: route[1]!,
            token: route[2]!,
            ...(aliasDomains.length > 1 ? { zones: aliasDomains.map((base, i) => ({ base, zoneId: zoneIds[i]! })) } : {}),
          }
        : null,
    aliasPool,
    centerUrl: env.CENTER_URL ?? "",
    signup,
    pepper: new TextEncoder().encode(pepper) as Uint8Array<ArrayBuffer>,
    adminToken,
    raw: env,
    mail,
    relay,
    sso,
    verifyEmail,
    turnstile: ts[0]
      ? { siteKey: ts[0], secret: ts[1]!, verifyUrl: env.TURNSTILE_VERIFY_URL || "https://challenges.cloudflare.com/turnstile/v0/siteverify" }
      : null,
    scimToken,
  };
}

/** Relay: ALIAS_SENDER and a way to send (the SEND binding). Half a setup fails closed. */
function parseRelay(env: Env): RelayConfig | null {
  const from = (env.ALIAS_SENDER ?? "").trim().toLowerCase();
  if (!from) return null;
  if (!/^[a-z0-9._+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(from)) throw new ConfigError("ALIAS_SENDER must be a plain address like relay@mail.example.com");
  const apiBase = env.RELAY_API_BASE ?? "";
  if (!env.SEND && !apiBase) throw new ConfigError("ALIAS_SENDER needs the send_email binding SEND");
  return { from, apiBase };
}

/**
 * Company sign-in: all three values or none (fail closed on a half setup, so a
 * server meant to require SSO never runs without it). The issuer must be https,
 * except a loopback address (tests, a local identity provider).
 */
function parseSso(env: Env): SsoConfig | null {
  const vals = [env.SSO_ISSUER ?? "", env.SSO_CLIENT_ID ?? "", env.SSO_CLIENT_SECRET ?? ""];
  const set = vals.filter((v) => v !== "").length;
  if (set === 0) {
    if (env.SSO_REQUIRED === "1") throw new ConfigError("SSO_REQUIRED=1 needs SSO_ISSUER, SSO_CLIENT_ID and secret SSO_CLIENT_SECRET");
    return null;
  }
  if (set !== 3) throw new ConfigError("SSO_ISSUER, SSO_CLIENT_ID and secret SSO_CLIENT_SECRET must be set together");
  let u: URL;
  try {
    u = new URL(vals[0]!);
  } catch {
    throw new ConfigError("SSO_ISSUER is not a URL");
  }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost";
  if (u.protocol !== "https:" && !(loopback && u.protocol === "http:")) throw new ConfigError("SSO_ISSUER must be an https URL");
  return { issuer: vals[0]!.replace(/\/+$/, ""), clientId: vals[1]!, clientSecret: vals[2]!, required: env.SSO_REQUIRED === "1" };
}


/**
 * WebAuthn relying party: PUBLIC_ORIGIN when set, otherwise the origin the
 * request came in on (fine behind Cloudflare, which sets the real host).
 */
export function relyingParty(cfg: Config, requestUrl: string): { origin: string; rpID: string; name: string } {
  const origin = new URL(cfg.publicOrigin || requestUrl).origin;
  return { origin, rpID: new URL(origin).hostname, name: cfg.appName };
}

/** Policy constants (not deployment-specific). */
export const POLICY = {
  sessionIdleMs: 12 * 60 * 60 * 1000,
  sessionAbsoluteMs: 7 * 24 * 60 * 60 * 1000,
  /** last_seen_at is written at most this often */
  sessionTouchMs: 60 * 1000,
  loginWindowMs: 15 * 60 * 1000,
  /** failed logins allowed per (email, ip) per window */
  loginMaxPerEmailIp: 10,
  /** failed logins allowed per ip per window, across all emails */
  loginMaxPerIp: 50,
  /** prelogin / passkey-options requests allowed per ip per window */
  preloginMaxPerIp: 100,
  /** registration attempts allowed per ip per window */
  registerMaxPerIp: 10,
  /** 監査 T-09: moves to the trash and deletes for good, per account per minute (a stolen session cannot wipe a vault at once). */
  deleteMaxPerMinute: 60,
  /** WebAuthn challenges are valid this long */
  challengeMs: 5 * 60 * 1000,
  maxPasskeysPerAccount: 20,
  maxItemBytes: 1024 * 1024,
  maxBodyBytes: 2 * 1024 * 1024,
  /** failed admin-token attempts allowed per ip per window */
  adminMaxPerIp: 10,
  /** longest invite lifetime an admin can ask for */
  inviteMaxTtlSeconds: 365 * 24 * 3600,
  /** aliases an account may have (active + disabled) */
  maxAliasesPerAccount: 1000,
  /** alias creations allowed per account per window (login window) */
  aliasCreateMaxPerWindow: 50,
  /** remote MCP tokens per account */
  maxMcpTokensPerAccount: 10,
  /** remote MCP token lifetime in days: the default and the longest one may ask for (audit T-05) */
  mcpTokenDefaultDays: 90,
  mcpTokenMaxDays: 365,
  /** /mcp requests allowed per token per window */
  mcpMaxPerToken: 600,
  /** failed /mcp authentications allowed per ip per window */
  mcpAuthFailMaxPerIp: 20,
  /** emergency access: the waiting period the grantor may choose, in days */
  emergencyMinWaitDays: 1,
  emergencyMaxWaitDays: 90,
  /** trusted contacts an account may register */
  maxEmergencyContacts: 10,
  /** members of one shared vault (owner included) */
  maxVaultMembers: 50,
  /** live items a shared vault may hold: removing a member re-wraps them all in one request */
  maxSharedVaultItems: 5000,
  /** a company sign-in must come back from the identity provider within this */
  ssoFlowMs: 10 * 60 * 1000,
  /** the proof it leaves is good for this long, once */
  ssoTicketMs: 10 * 60 * 1000,
  /** company sign-ins started per ip per window */
  ssoStartMaxPerIp: 30,
  /** support desk: subject and message length (characters) */
  supportSubjectMax: 120,
  supportBodyMax: 4000,
  /** support requests and follow-ups an account may send per window */
  supportMaxPerWindow: 10,
  /** requests an account may have open (not closed) at once */
  supportMaxOpen: 5,
  /** messages in one request before the user has to open a new one */
  supportMaxMessages: 100,
  /** failed SCIM-token attempts allowed per ip per window */
  scimMaxPerIp: 10,
  /** SCIM list pages are at most this long */
  scimMaxPage: 200,
} as const;
