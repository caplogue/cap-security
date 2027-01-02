// The ONLY place that reads environment variables / secrets.
// Every deployment-specific value comes from wrangler.jsonc `vars` or a secret.

import { trimTrailing } from "@cap/core/encoding";
import type { RoutingConfig } from "./routing.ts";
import type { PoolConfig } from "./aliaspool.ts";
import { allowConfigured } from "./outbound.ts";

export interface Env {
  DB: D1Database;
  /** R2 bucket for encrypted file attachments (src/attachments.ts). Unbound = attachments off (404). */
  FILES?: R2Bucket;
  /** Static web vault (apps/web/dist). Optional so the API runs without it. */
  ASSETS?: Fetcher;
  APP_NAME?: string;
  /**
   * #5715 (申請:fidocert): "1" opens the FIDO2 conformance API under /fido2 (src/fido/conformance.ts) on a TEST
   * server only. Unset everywhere else (404). FIDO_CONFORMANCE_MDS: the MDS BLOB URLs, comma-separated;
   * FIDO_CONFORMANCE_MDS_ROOT: PEM of the root that signs them (unset: FIDO's own root). FIDO_CONFORMANCE_ROOTS:
   * JSON {format: [PEM]}, the tool's attestation roots for the formats the library checks against its own roots.
   */
  FIDO_CONFORMANCE?: string;
  FIDO_CONFORMANCE_MDS?: string;
  FIDO_CONFORMANCE_MDS_ROOT?: string;
  FIDO_CONFORMANCE_ROOTS?: string;
  PUBLIC_ORIGIN?: string;
  /**
   * #3396: the origins of the browser extension that may finish a passkey sign-in from its own page, comma-separated,
   * each "chrome-extension://<32 letters a-p>". Unset: the project's extension in the Chrome Web Store
   * (OWN_EXTENSION_ORIGINS). Empty: none.
   */
  EXTENSION_ORIGINS?: string;
  /** The operator's public site (e.g. "https://example.com"): its /legal/, /terms/ and /privacy/ are also served
   * on this instance's own host (a payment provider asks for the commercial-transactions notice on the shop's domain). Empty: off. */
  LEGAL_PAGES_ORIGIN?: string;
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
  /** Date and time with offset, e.g. "2027-01-01T00:00:00+09:00": no new relayed alias before it. Unset = open. */
  RELAY_OPENS_AT?: string;
  /** Tests only: a fake relay API instead of the SEND binding. */
  RELAY_API_BASE?: string;
  CENTER_URL?: string;
  SIGNUP?: string;
  /**
   * Secret, 32+ characters: mixed into every stored password check (auth_hash). Its version is PEPPER_VER
   * (default 1). To replace it (docs/THREAT_MODEL.md, "Replacing PEPPER"), put the new value in PEPPER_NEXT
   * (version PEPPER_VER + 1): each account moves to it at its next sign-in. Once every account has moved,
   * PEPPER may be removed; then PEPPER_NEXT alone signs in.
   */
  PEPPER?: string;
  PEPPER_VER?: string;
  PEPPER_NEXT?: string;
  /**
   * Secret, 32+ characters. Seals the authenticator-app (TOTP) secrets (src/second.ts). Unset = sealed with a
   * key derived from PEPPER, as before. Seals made either way keep opening; each one moves to this key when used.
   */
  TOTP_SEAL_KEY?: string;
  /** Secret, 32+ characters. Seals the audit log into a keyed chain (src/auditchain.ts). Unset = no chain. */
  AUDIT_KEY?: string;
  /**
   * Secret: the key of a log watch. Set together with LOGWATCH_URL = audit rows are forwarded there after they are written
   * (src/logwatch.ts: sign-ins, second steps removed, sharing, admin actions; no e-mail address, nothing from a vault).
   * Unset = nothing is sent.
   */
  LOGWATCH_KEY?: string;
  /** Where the audit rows go (https; POST { events: [...] } with Authorization: Bearer LOGWATCH_KEY). Unset = nothing is sent. */
  LOGWATCH_URL?: string;
  /** Audit rows older than this many days are deleted by the daily cron. Unset = kept. */
  AUDIT_RETENTION_DAYS?: string;
  /** The address (ip) of audit rows older than this many days is erased by the daily cron. Unset = kept. */
  AUDIT_IP_DAYS?: string;
  /** Secret. Bearer token for /api/admin/* (every scope, no expiry). Unset (and no ADMIN_TOKENS) = admin API off. */
  /** #2704: P-256 private JWK for Web Push (VAPID). Unset: no notifications (the phone still finds requests when opened) */
  VAPID_KEY?: string;
  /** #3646: the Firebase project's service account JSON (FCM HTTP v1) for the Android app's notifications. Unset: the app's switch is hidden */
  FCM_SA?: string;
  ADMIN_TOKEN?: string;
  /**
   * Secret (監査 T-14). Scoped admin tokens as JSON: [{"name","scope":["invites"|"support"|"accounts"|"pro"],"hash","expires"}].
   * `hash` is the SHA-256 (hex) of the token, never the token. `expires` is an ISO date or ms since 1970; past it the token gets 401.
   * Works beside ADMIN_TOKEN (which keeps every scope) or alone.
   */
  ADMIN_TOKENS?: string;
  /**
   * Var (#1639, ASVS V2.3.5). "1" = the high-value admin calls (account delete, review-plan, PRO site add and
   * accept, backup run) need a second admin key with another name to approve (src/approval.ts). Unset = off.
   */
  ADMIN_TWO_PERSON?: string;
  /** Var (監査 T-14). The Cloudflare Access application's AUD tag: set, every /api/admin/* call needs a valid Cf-Access-Jwt-Assertion (else 403). */
  ADMIN_ACCESS_AUD?: string;
  /** Var, with ADMIN_ACCESS_AUD: the Access team name (<team>.cloudflareaccess.com). */
  ADMIN_ACCESS_TEAM?: string;
  /** Tests only: where the Access signing keys are read from (default https://<team>.cloudflareaccess.com/cdn-cgi/access/certs). */
  ADMIN_ACCESS_CERTS_URL?: string;
  /** Optional: an https:// address that is POSTed {source, content} when a support request comes in (never the text). */
  SUPPORT_NOTIFY_URL?: string;
  /** #1671: where the daily cron fetches the passkey site list (default: 2factorauth/passkeys). Tests point it at a fake. */
  PASSKEY_SITES_URL?: string;
  /** Secret. Sent as X-API-Key to SUPPORT_NOTIFY_URL. */
  SUPPORT_NOTIFY_KEY?: string;
  /** #4442 hosted edition: where the form records go (the operator's form ledger, POST /hook/forms; never the values). Unset = nothing is sent. */
  FORM_HOOK_URL?: string;
  /** #5396 hosted edition: a service binding to the operator's task list. With PM_SVC_KEY and PM_ACCOUNTS,
   * two-person approvals, loan requests on the listed accounts' vaults and those accounts' "new way in" mails become
   * tasks there, and are closed when settled (src/cloud/pmlink.ts). Unset = nothing is sent or kept. */
  PM?: Fetcher;
  /** Secret, with PM: the task list's service key (sent as x-key). */
  PM_SVC_KEY?: string;
  /** With PM: the operator's own account ids, comma-separated. Only these accounts' loans and notices are handed over. */
  PM_ACCOUNTS?: string;
  /** Secret, with FORM_HOOK_URL: sent as x-form-key. */
  FORM_INGEST_KEY?: string;
  /** /.well-known/security.txt (RFC 9116): where to report a vulnerability in this server, "mailto:…" or "https://…". Unset = no file (404). */
  SECURITY_CONTACT?: string;
  /** With SECURITY_CONTACT: an https:// page with the disclosure policy (optional). */
  SECURITY_POLICY?: string;
  /** With SECURITY_CONTACT: an https:// URL of the OpenPGP key to encrypt reports with (security.txt "Encryption:"). Unset = no line. */
  SECURITY_ENCRYPTION?: string;
  /** security.txt "Acknowledgments:": an https page thanking the people who reported vulnerabilities. Unset = no line. */
  SECURITY_ACKNOWLEDGMENTS?: string;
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
  /**
   * World ID 4.0 as a second step (#568, src/worldid.ts): the app (app_…) and relying party (rp_…) from the
   * World Developer Portal, and the secret signing key of the relying party (hex). All three or none.
   */
  WORLDID_APP_ID?: string;
  WORLDID_RP_ID?: string;
  WORLDID_SIGNING_KEY?: string;
  /** Tests only: a fake verify endpoint base (default https://developer.world.org). */
  WORLDID_VERIFY_BASE?: string;
  /**
   * The origin that serves the framed Turnstile page ("https://check.example.com": another host
   * routed to this same Worker; needs PUBLIC_ORIGIN). Empty = this origin (self-hosting default).
   * Apart from the vault's origin, so Cloudflare's script never runs where the vault's
   * localStorage and the apps' bridges are (MASVS-PLATFORM-2). That host answers /turnstile only.
   */
  TURNSTILE_ORIGIN?: string;
  /** "1" = every sign-in also needs the company sign-in (passkey-only sign-in is off). */
  SSO_REQUIRED?: string;
  /**
   * "1" = accept an ID token that does not say email_verified (Microsoft Entra ID never does; its
   * email claim is set by the tenant's administrator). Without it only email_verified true counts.
   */
  SSO_TRUST_EMAIL?: string;
  /** Secret. Bearer token for SCIM 2.0 provisioning at /api/scim/v2 (32+ characters). Unset = SCIM off. */
  SCIM_TOKEN?: string;
  /**
   * Sessions bound to the device (監査 T-59, src/http.ts). "optional" (default): a client that sends a public
   * key at sign-in gets a bound session (every request signed, x-cap-proof); one that does not, as before.
   * "required": signing in without a key is refused and unbound sessions get 401. Set it once every app
   * in use sends the key.
   */
  SESSION_BINDING?: string;
  /**
   * Onion entrance (docs/onion.md). ONION_RELAY_KEY (secret, 32+ characters) is the header x-cap-relay the
   * relay in front of the hidden service adds: requests carrying it count as one client, "onion", in the
   * rate limits and logs, never as the relay's address. ONION_ORIGIN ("http://vault.<56 letters>.onion",
   * or the bare address when the onion serves only the vault) is announced to Tor Browser with Onion-Location; it needs the key. Both unset = no onion entrance.
   */
  ONION_ORIGIN?: string;
  ONION_RELAY_KEY?: string;
  /**
   * Var. SHA-256 fingerprints (hex, comma separated) of the relay's TLS client certificates (Cloudflare API Shield
   * mTLS on the vault's host, docs/onion.md "Client certificate"). Set = a request counts as the relay only when the
   * connection was made with one of them as well as carrying the key (ASVS V12.3.5).
   */
  ONION_RELAY_CERT?: string;
  /**
   * ASVS V6.3.3 (#1470): a master-password sign-in needs a second step. "" / "0" (default): optional, as before.
   * "1": a security key or an authenticator app. "hardware" (ASVS L3): a security key only; the app's codes
   * are not taken (backup codes still are, the way back when the key is lost). An account without one gets an
   * enroll-only session (src/http.ts) that can only set one up; then it signs in again. A passkey sign-in
   * (user verification required) is two factors already and is not affected. docs/THREAT_MODEL.md.
   */
  REQUIRE_SECOND_FACTOR?: string;
}

// A label in front (vault.<onion>) is allowed: Tor ignores it, and the relay sends the vault's name to the
// vault and the bare address to the public site (deploy/onion/Caddyfile).
// https, or http on this computer (tests and local development)
export const TURNSTILE_ORIGIN_RE = /^(?:https:\/\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?|http:\/\/(?:localhost|127\.0\.0\.1))(?::\d{1,5})?$/;
export const ONION_ORIGIN_RE = /^http:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)?[a-z2-7]{56}\.onion$/;

export interface SsoConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** every sign-in needs a fresh company sign-in for the same email */
  required: boolean;
  /** SSO_TRUST_EMAIL=1: a token without email_verified is accepted (audit T-22) */
  trustEmail: boolean;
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
  /** "" = the Turnstile page is served on this origin; otherwise that origin (TURNSTILE_ORIGIN) */
  origin: string;
}

/** sso = only people the company's identity provider vouches for (needs SSO_*). */
export type SignupMode = "open" | "invite" | "closed" | "sso";

export interface Config {
  appName: string;
  publicOrigin: string;
  /** #3396: extension origins a passkey sign-in (and nothing else) may come from, next to the vault's own origin */
  extensionOrigins: string[];
  /** The first (default) alias domain; "" = aliases off. */
  /** RELAY_OPENS_AT in ms, or null: new relayed aliases are refused before it. */
  relayOpensAt: number | null;
  aliasDomain: string;
  /** Every alias domain, the first being aliasDomain. Empty when aliases are off. */
  aliasDomains: string[];
  /** null = a catch-all already routes ALIAS_DOMAIN to this Worker. */
  aliasRouting: RoutingConfig | null;
  /** null = every relayed alias is on ALIAS_DOMAIN itself. */
  aliasPool: PoolConfig | null;
  centerUrl: string;
  signup: SignupMode;
  /**
   * The oldest pepper this server has (PEPPER, or PEPPER_NEXT alone). Keys the answers an unknown email gets
   * (prelogin, passkey options): they must not change while accounts keep theirs. Never used for auth_hash.
   */
  pepper: Uint8Array<ArrayBuffer>;
  /** Every pepper this server has, by version. auth_hash / recovery_auth_hash are checked with the account's version. */
  peppers: ReadonlyMap<number, Uint8Array<ArrayBuffer>>;
  /** The newest version: new and changed hashes are made with it, and a sign-in moves an older account to it. */
  pepperVer: number;
  /** TOTP_SEAL_KEY, or null = seal with the key derived from `pepper` (src/second.ts). */
  totpSealKey: Uint8Array<ArrayBuffer> | null;
  /** "" when the admin API is disabled. */
  adminToken: string;
  /** ADMIN_TOKENS (監査 T-14) */
  adminTokens: AdminKey[];
  /** ADMIN_ACCESS_AUD / ADMIN_ACCESS_TEAM (監査 T-14); null = no Access check */
  adminAccess: { aud: string; issuer: string; certsUrl: string } | null;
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
  /** null = World ID is not offered as a second step */
  worldId: WorldIdConfig | null;
  /** "" = SCIM provisioning is off. */
  scimToken: string;
  /** SESSION_BINDING (監査 T-59) */
  sessionBinding: "optional" | "required";
  /** REQUIRE_SECOND_FACTOR (ASVS V6.3.3) */
  requireSecondFactor: "off" | "any" | "hardware";
}

export class ConfigError extends Error {}

export interface WorldIdConfig {
  appId: string;
  rpId: string;
  /** never sent to a browser: only signs the request context (src/worldid.ts) */
  signingKey: string;
  verifyBase: string;
}

const worldIdVars = (env: Env) => [env.WORLDID_APP_ID ?? "", env.WORLDID_RP_ID ?? "", env.WORLDID_SIGNING_KEY ?? ""];
/** Why the three World ID settings do not make a setting ("" = they do). */
function worldIdFault(v: string[]): string {
  if (v.some((x) => x === "")) return "WORLDID_APP_ID, WORLDID_RP_ID and secret WORLDID_SIGNING_KEY must be set together";
  if (!/^app_[0-9a-z_]{8,64}$/.test(v[0]!)) return "WORLDID_APP_ID is not an app id";
  if (!/^rp_[0-9a-z]{8,64}$/.test(v[1]!)) return "WORLDID_RP_ID is not a relying party id";
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(v[2]!)) return "WORLDID_SIGNING_KEY is not a 32-byte hex key";
  return "";
}
/** World ID is set up on this server (the same test as parseWorldId, without the log line): the web vault's policy lets the browser reach World's bridge only then (src/cspweb.ts). */
export const worldIdConfigured = (env: Env): boolean => worldIdFault(worldIdVars(env)) === "";

function parseWorldId(env: Env): WorldIdConfig | null {
  const v = worldIdVars(env);
  if (v.every((x) => x === "")) return null;
  // a half-made setting turns World ID off (logged), not the whole vault: the vars go out with the code and
  // the secret after it (npm run secret), so for a moment only some are there
  const why = worldIdFault(v);
  if (why) return (console.error(`${why}: World ID is off`), null);
  return { appId: v[0]!, rpId: v[1]!, signingKey: v[2]!, verifyBase: (env.WORLDID_VERIFY_BASE || "https://developer.world.org").replace(/\/$/, "") };
}

/** What a scoped admin token may reach (監査 T-14). ADMIN_TOKEN has them all. */
export const ADMIN_SCOPES = ["invites", "support", "accounts", "pro"] as const;
export type AdminScope = (typeof ADMIN_SCOPES)[number];
export interface AdminKey {
  name: string;
  scope: AdminScope[];
  /** SHA-256 of the token, lower-case hex */
  hash: string;
  /** ms since 1970 */
  expires: number;
}

function parseAdminTokens(raw: string | undefined): AdminKey[] {
  if (!raw || raw.trim() === "") return [];
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    throw new ConfigError("secret ADMIN_TOKENS is not JSON");
  }
  if (!Array.isArray(v) || v.length > 50) throw new ConfigError("secret ADMIN_TOKENS must be a list (at most 50)");
  const names = new Set<string>();
  return v.map((t: any) => {
    const name = typeof t?.name === "string" ? t.name.trim() : "";
    if (!/^[A-Za-z0-9._-]{1,40}$/.test(name) || names.has(name)) throw new ConfigError("ADMIN_TOKENS: each needs its own name (letters, digits, . _ -)");
    names.add(name);
    const hash = typeof t.hash === "string" ? t.hash.toLowerCase() : "";
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new ConfigError(`ADMIN_TOKENS ${name}: hash must be the SHA-256 of the token in hex`);
    const scope = Array.isArray(t.scope) ? [...new Set(t.scope as unknown[])] : [];
    if (scope.length === 0 || scope.some((x) => !(ADMIN_SCOPES as readonly unknown[]).includes(x))) {
      throw new ConfigError(`ADMIN_TOKENS ${name}: scope must list some of ${ADMIN_SCOPES.join(", ")}`);
    }
    const expires = typeof t.expires === "number" ? t.expires : typeof t.expires === "string" ? Date.parse(t.expires) : NaN;
    if (!Number.isFinite(expires)) throw new ConfigError(`ADMIN_TOKENS ${name}: expires must be a date`);
    return { name, scope: scope as AdminScope[], hash, expires };
  });
}

function parseAdminAccess(env: Env): Config["adminAccess"] {
  const aud = (env.ADMIN_ACCESS_AUD ?? "").trim();
  if (aud === "") return null;
  const team = (env.ADMIN_ACCESS_TEAM ?? "").trim().toLowerCase();
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(team)) throw new ConfigError("ADMIN_ACCESS_AUD needs ADMIN_ACCESS_TEAM (the <team> of <team>.cloudflareaccess.com)");
  const issuer = `https://${team}.cloudflareaccess.com`;
  return { aud, issuer, certsUrl: env.ADMIN_ACCESS_CERTS_URL || `${issuer}/cdn-cgi/access/certs` };
}

export function loadConfig(env: Env): Config {
  allowConfigured(env); // the operator's hosts join the outbound allowlist (src/outbound.ts)
  const { peppers, pepperVer, oldest } = parsePeppers(env);
  const sealKey = env.TOTP_SEAL_KEY ?? "";
  if (sealKey !== "" && sealKey.length < 32) throw new ConfigError("secret TOTP_SEAL_KEY is shorter than 32 characters");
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
  const tsOrigin = env.TURNSTILE_ORIGIN ?? "";
  if (tsOrigin) {
    if (!TURNSTILE_ORIGIN_RE.test(tsOrigin)) throw new ConfigError("TURNSTILE_ORIGIN must be https://<host>, with no path or trailing slash");
    if (!env.PUBLIC_ORIGIN) throw new ConfigError("TURNSTILE_ORIGIN needs PUBLIC_ORIGIN (the vault's origin, which alone may frame the check)");
    if (new URL(env.PUBLIC_ORIGIN).origin === tsOrigin) throw new ConfigError("TURNSTILE_ORIGIN must differ from PUBLIC_ORIGIN");
  }
  const sessionBinding = (env.SESSION_BINDING || "optional") as Config["sessionBinding"];
  if (sessionBinding !== "optional" && sessionBinding !== "required") throw new ConfigError("SESSION_BINDING must be optional or required");
  const rsf = env.REQUIRE_SECOND_FACTOR ?? "";
  if (!["", "0", "1", "hardware"].includes(rsf)) throw new ConfigError('REQUIRE_SECOND_FACTOR must be "0", "1" or "hardware"');
  const requireSecondFactor: Config["requireSecondFactor"] = rsf === "1" ? "any" : rsf === "hardware" ? "hardware" : "off";
  const relayKey = env.ONION_RELAY_KEY ?? "";
  if (relayKey !== "" && relayKey.length < 32) throw new ConfigError("secret ONION_RELAY_KEY is shorter than 32 characters (docs/onion.md: openssl rand -base64 48)");
  // The relay sends the key as a header: a pasted newline or space would never match, and every relayed
  // request would silently count as the relay's own address.
  if (relayKey !== "" && !/^[\x21-\x7e]+$/.test(relayKey)) throw new ConfigError("secret ONION_RELAY_KEY must be printable characters without spaces or line breaks (docs/onion.md)");
  for (const p of (env.ONION_RELAY_CERT ?? "").split(",").map((x) => x.trim().replace(/:/g, "")).filter(Boolean))
    if (!/^[0-9a-fA-F]{64}$/.test(p)) throw new ConfigError("ONION_RELAY_CERT must be SHA-256 fingerprints of the relay's client certificates (64 hex characters, comma separated; docs/onion.md)");
  if (env.ONION_RELAY_CERT && !relayKey) throw new ConfigError("ONION_RELAY_CERT needs the secret ONION_RELAY_KEY as well (docs/onion.md)");
  if (env.ONION_ORIGIN) {
    if (!ONION_ORIGIN_RE.test(env.ONION_ORIGIN)) throw new ConfigError("ONION_ORIGIN must look like http://vault.<56 lowercase letters>.onion (or without vault.), with no path or trailing slash (docs/onion.md)");
    if (!relayKey) throw new ConfigError("ONION_ORIGIN needs the secret ONION_RELAY_KEY: put the key in first (docs/onion.md, step 5), then publish the onion");
  }
  return {
    appName: env.APP_NAME || "CAP SECURITY",
    publicOrigin: env.PUBLIC_ORIGIN ?? "",
    extensionOrigins: extensionOriginsOf(env.EXTENSION_ORIGINS),
    relayOpensAt: parseRelayOpensAt(env.RELAY_OPENS_AT),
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
    pepper: oldest,
    peppers,
    pepperVer,
    totpSealKey: sealKey ? bytes(sealKey) : null,
    adminToken,
    adminTokens: parseAdminTokens(env.ADMIN_TOKENS),
    adminAccess: parseAdminAccess(env),
    raw: env,
    mail,
    relay,
    sso,
    verifyEmail,
    turnstile: ts[0]
      ? { siteKey: ts[0], secret: ts[1]!, verifyUrl: env.TURNSTILE_VERIFY_URL || "https://challenges.cloudflare.com/turnstile/v0/siteverify", origin: tsOrigin }
      : null,
    worldId: parseWorldId(env),
    scimToken,
    sessionBinding,
    requireSecondFactor,
  };
}

const bytes = (s: string) => new TextEncoder().encode(s) as Uint8Array<ArrayBuffer>;

/**
 * PEPPER (version PEPPER_VER, default 1) and PEPPER_NEXT (the version after it). Either may be missing, not
 * both: PEPPER alone is the usual server, both is a replacement under way, PEPPER_NEXT alone is one finished.
 */
function parsePeppers(env: Env) {
  const cur = env.PEPPER ?? "";
  const next = env.PEPPER_NEXT ?? "";
  const ver = env.PEPPER_VER === undefined || env.PEPPER_VER === "" ? 1 : Number(env.PEPPER_VER);
  if (!Number.isInteger(ver) || ver < 1 || ver > 1000) throw new ConfigError("PEPPER_VER must be a whole number from 1 to 1000");
  if (cur === "" && next === "") throw new ConfigError("secret PEPPER is missing or shorter than 32 characters");
  if (cur !== "" && cur.length < 32) throw new ConfigError("secret PEPPER is missing or shorter than 32 characters");
  if (next !== "" && next.length < 32) throw new ConfigError("secret PEPPER_NEXT is shorter than 32 characters");
  if (next !== "" && next === cur) throw new ConfigError("secret PEPPER_NEXT must differ from PEPPER");
  const peppers = new Map<number, Uint8Array<ArrayBuffer>>();
  if (cur) peppers.set(ver, bytes(cur));
  if (next) peppers.set(ver + 1, bytes(next));
  return { peppers, pepperVer: next ? ver + 1 : ver, oldest: bytes(cur || next) };
}

/** A value without an offset, or no date at all, is refused: the opening must not move with the machine's time zone. */
function parseRelayOpensAt(v: string | undefined): number | null {
  const s = (v ?? "").trim();
  if (!s) return null;
  const t = /T\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2})$/.test(s) ? Date.parse(s) : NaN;
  if (Number.isNaN(t)) throw new ConfigError("RELAY_OPENS_AT must look like 2027-01-01T00:00:00+09:00");
  return t;
}

/** Why no relayed alias can be made yet (shown to the user as is), or null when the relay is open. */
export function relayNotOpen(cfg: Pick<Config, "relayOpensAt">, now = Date.now()): string | null {
  if (cfg.relayOpensAt === null || now >= cfg.relayOpensAt) return null;
  const day = new Date(cfg.relayOpensAt).toLocaleDateString("en-US", { timeZone: "Asia/Tokyo", year: "numeric", month: "long", day: "numeric" });
  return `Forwarding aliases open on ${day} (Japan time).`;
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
  return { issuer: trimTrailing(vals[0]!, "/"), clientId: vals[1]!, clientSecret: vals[2]!, required: env.SSO_REQUIRED === "1", trustEmail: env.SSO_TRUST_EMAIL === "1" };
}


/**
 * #3396: the project's own extension (its fixed id in the Chrome Web Store). A page of the extension may ask the
 * browser for the vault's passkey (Chrome 122+, with the vault's host permission); the browser then writes the
 * extension's origin into clientDataJSON. Only POST /api/passkey/login accepts it, and only these ids: any other
 * extension's origin is refused like any other site's. Firefox gives each install its own random origin, so it
 * cannot be listed and is not accepted.
 */
export const OWN_EXTENSION_ORIGINS: readonly string[] = ["chrome-extension://mgipikagniedamdegmgdjlkiiffoikae"];
const EXTENSION_ORIGIN_RE = /^chrome-extension:\/\/[a-p]{32}$/;
export function extensionOriginsOf(v: string | undefined): string[] {
  if (v === undefined) return [...OWN_EXTENSION_ORIGINS];
  const list = v.split(/[\s,]+/).filter(Boolean);
  if (list.length > 8 || list.some((o) => !EXTENSION_ORIGIN_RE.test(o))) throw new ConfigError("EXTENSION_ORIGINS: at most 8, each like chrome-extension://<32 letters a-p> (no path, no trailing slash)");
  return [...new Set(list)];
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
  /**
   * #5169: the same two for a session its device asked to keep (session.keep = 1; only one bound to a device key):
   * the app stays open on a device that is in use, and a device left alone for 90 days needs the master password.
   */
  keepIdleMs: 90 * 24 * 60 * 60 * 1000,
  keepAbsoluteMs: 365 * 24 * 60 * 60 * 1000,
  /** #5169: wrong passcodes in a row before the device's passcode is gone (routes/devicepin.ts) */
  pinMaxTries: 5,
  /** last_seen_at is written at most this often */
  sessionTouchMs: 60 * 1000,
  /**
   * ASVS V7.1.2 (#1475): sessions one account may have at once. A new sign-in past it ends the ones used least
   * recently (docs/THREAT_MODEL.md "Session lifetime and concurrent sessions").
   */
  maxSessions: 20,
  /**
   * #3352: a sign-in that asks for it (`include`) gets its first sync in the same answer: at most this many item
   * rows over all vaults, and at most this many vaults. A vault past either gets only `next` (the client reads
   * it the usual way, GET /api/sync).
   */
  firstSyncRows: 2000,
  firstSyncVaults: 20,
  loginWindowMs: 15 * 60 * 1000,
  /** failed logins allowed per (email, ip) per window */
  loginMaxPerEmailIp: 10,
  /** failed logins allowed per ip per window, across all emails */
  loginMaxPerIp: 50,
  /**
   * failed logins per email per window across every address (監査 T-07). Not a hard lock: the 10th failure makes the next try
   * wait 1 min, the 20th 5 min, the 30th and later 15 min (loginEmailSteps), so many addresses cannot guess one account fast
   * and the owner is never shut out for longer than 15 minutes.
   */
  loginMaxPerEmail: 30,
  /** [failures of the email in the window, wait after that failure in ms], highest first */
  loginEmailSteps: [[30, 15 * 60 * 1000], [20, 5 * 60 * 1000], [10, 60 * 1000]] as [number, number][],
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
  /** ASVS V6.4.1: invite lifetime when ttl_seconds is left out */
  inviteDefaultTtlSeconds: 7 * 24 * 3600,
  /** longest invite lifetime an admin can ask for; also caps old codes stored without an expiry */
  inviteMaxTtlSeconds: 30 * 24 * 3600,
  /** #1576 promo codes: codes made in one admin call, days of Premium one code gives, uses one code allows, its longest life */
  promoMaxPerCall: 100,
  promoMaxDays: 366,
  promoMaxUses: 1000,
  promoMaxTtlDays: 366,
  /** wrong promo codes allowed per ip and per account per window (login window) */
  promoFailMaxPerIp: 10,
  promoFailMaxPerAccount: 10,
  /** aliases an account may have (active + disabled) */
  maxAliasesPerAccount: 1000,
  /** alias creations allowed per account per window (login window) */
  aliasCreateMaxPerWindow: 50,
  /** service accounts (v1.1) per account, their default and longest lifetime in days */
  maxServiceAccountsPerAccount: 20,
  serviceAccountDefaultDays: 90,
  serviceAccountMaxDays: 365,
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
  /** re-wrapped item keys one recovery request may carry (a 2 MB body holds ~10,000; more go to the stage first) */
  recoveryChunkItems: 5000,
  /** re-wrapped item keys an account may stage ahead of one recovery reset */
  recoveryStageMax: 200_000,
  /** ASVS V6.4.3: without the second step, the recovery code works alone only after this hold */
  recoveryHoldMs: 72 * 3600 * 1000,
  /** ... and for this long after the hold ends (then a new hold) */
  recoveryHoldOpenMs: 7 * 24 * 3600 * 1000,
  /** the grant a passed second step (or an ended hold) gives the recovering device */
  recoveryGrantMs: 30 * 60 * 1000,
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
  /**
   * ASVS V2.4.2 (#1459): sends faster than a person types are refused (429). A support request or follow-up at
   * most once per humanGapMs; creating aliases, shared-vault members or trusted contacts at most humanBurstMax per humanGapMs.
   */
  humanGapMs: 1000,
  humanBurstMax: 5,
} as const;
