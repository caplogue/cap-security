// Company sign-in with OpenID Connect (authorization code flow + PKCE, confidential client).
//
// What it proves and what it does not: the identity provider says "this browser
// belongs to <email>". That is checked here (signature from the provider's keys,
// issuer, audience, expiry, nonce) and turned into a short, single-use ticket.
// The vault is still opened with the person's own master password, which never
// reaches the identity provider or this server. So a company admin can decide
// who may sign in, but cannot read anyone's vault.

import { fromB64url, toB64url, trimTrailing, utf8 } from "@cap/core/encoding";
import type { SsoConfig } from "./config.ts";
import { normEmail } from "./util.ts";
import { allowLearned, out } from "./outbound.ts";

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}
interface Jwk extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

const cache = new Map<string, { at: number; v: unknown }>();
const CACHE_MS = 60 * 60 * 1000;

async function getJson<T>(url: string, fresh = false): Promise<T> {
  const hit = cache.get(url);
  if (!fresh && hit && Date.now() - hit.at < CACHE_MS) return hit.v as T;
  const r = await out("sso")(url, { headers: { accept: "application/json" } });
  if (!r.ok) throw new SsoError(`identity provider answered ${r.status} for ${new URL(url).pathname}`);
  const v = (await r.json()) as T;
  cache.set(url, { at: Date.now(), v });
  return v;
}

export class SsoError extends Error {}

/** The provider's metadata. Its issuer must be exactly the configured one (no mix-ups between providers). */
export async function discover(sso: SsoConfig): Promise<Discovery> {
  const d = await getJson<Discovery>(`${sso.issuer}/.well-known/openid-configuration`);
  if ((d.issuer === undefined ? undefined : trimTrailing(d.issuer, "/")) !== sso.issuer) throw new SsoError("issuer in the provider's metadata does not match SSO_ISSUER");
  for (const k of ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const) {
    if (typeof d[k] !== "string") throw new SsoError(`provider metadata has no ${k}`);
  }
  // the configured issuer names its own token and key endpoints: only those join the allowlist (src/outbound.ts)
  allowLearned("sso", [d.token_endpoint, d.jwks_uri]);
  return d;
}

/**
 * ASVS V6.8.4・V7.1.3・V7.6.1 (#1474): how fresh the sign-in at the provider must be. Sent as max_age, so the
 * provider asks the person again when their session there is older; auth_time in the id_token must then be
 * within this many seconds (OIDC Core 3.1.2.1: with max_age the provider MUST send auth_time). A token with
 * no auth_time is refused: we cannot tell when the person last proved who they are. acr / amr are not
 * used: the provider's own factor policy is the company's to set, and the vault still needs the master
 * password (and its own second step) after the ticket. README "Company sign-in" says the same.
 */
export const SSO_MAX_AGE_SECONDS = 600;

/** auth_time must be a number no older than SSO_MAX_AGE_SECONDS (+ clock skew) and not in the future. */
export function checkAuthTime(claims: Record<string, unknown>, now = Date.now(), skew = 60): void {
  const t = claims.auth_time;
  if (typeof t !== "number" || !Number.isFinite(t)) throw new SsoError("the provider did not say when the person signed in (auth_time)");
  const sec = Math.floor(now / 1000);
  if (sec - t > SSO_MAX_AGE_SECONDS + skew) throw new SsoError("the sign-in at the provider is too old");
  if (t - skew > sec) throw new SsoError("auth_time is in the future");
}

const rand = (n = 32) => toB64url(crypto.getRandomValues(new Uint8Array(n)));

export async function pkceChallenge(verifier: string): Promise<string> {
  return toB64url(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(verifier))));
}

/** Everything one sign-in needs. The caller stores state (hashed), nonce and verifier. */
export async function startFlow(sso: SsoConfig, redirectUri: string) {
  const d = await discover(sso);
  const state = rand();
  const nonce = rand();
  const verifier = rand();
  const u = new URL(d.authorization_endpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", sso.clientId);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("scope", "openid email profile");
  u.searchParams.set("state", state);
  u.searchParams.set("nonce", nonce);
  u.searchParams.set("code_challenge", await pkceChallenge(verifier));
  u.searchParams.set("code_challenge_method", "S256");
  u.searchParams.set("max_age", String(SSO_MAX_AGE_SECONDS));
  return { url: u.toString(), state, nonce, verifier };
}

/** Code → tokens → a verified email. Throws SsoError on anything not exactly right. */
export async function finishFlow(sso: SsoConfig, redirectUri: string, code: string, nonce: string, verifier: string): Promise<string> {
  const d = await discover(sso);
  const r = await out("sso")(d.token_endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
      authorization: "Basic " + btoa(`${encodeURIComponent(sso.clientId)}:${encodeURIComponent(sso.clientSecret)}`),
    },
    body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier }).toString(),
  });
  if (!r.ok) throw new SsoError(`token endpoint answered ${r.status}`);
  const t = (await r.json()) as { id_token?: unknown };
  if (typeof t.id_token !== "string") throw new SsoError("no id_token in the token response");
  const claims = await verifyIdToken(sso, d, t.id_token);
  if (claims.nonce !== nonce) throw new SsoError("nonce does not match");
  checkAuthTime(claims);
  return emailOf(sso, claims);
}

/**
 * Audit T-22: the email the provider vouches for, or SsoError. Only `email` counts, and only with
 * email_verified true (boolean or "true"). preferred_username and upn are never used: they are
 * names a tenant user may set, not addresses the provider checked. A provider that never says
 * email_verified (Microsoft Entra ID) needs SSO_TRUST_EMAIL=1, which accepts a missing claim
 * (never a false one).
 */
export function emailOf(sso: Pick<SsoConfig, "trustEmail">, claims: Record<string, unknown>): string {
  const v = claims.email_verified;
  const verified = v === true || v === "true";
  if (!verified && !(sso.trustEmail && v === undefined)) throw new SsoError("email is not verified at the provider");
  const email = normEmail(claims.email);
  if (!email) throw new SsoError("the provider did not say an email address");
  return email;
}

type ImportAlg = Parameters<typeof crypto.subtle.importKey>[2];
type VerifyAlg = Parameters<typeof crypto.subtle.verify>[0];
const ALGS: Record<string, { imp: ImportAlg; ver: VerifyAlg }> = {
  RS256: { imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, ver: { name: "RSASSA-PKCS1-v1_5" } },
  ES256: { imp: { name: "ECDSA", namedCurve: "P-256" }, ver: { name: "ECDSA", hash: "SHA-256" } },
};

function part(s: string | undefined): Record<string, unknown> {
  try {
    return JSON.parse(new TextDecoder().decode(fromB64url(s ?? ""))) as Record<string, unknown>;
  } catch {
    throw new SsoError("malformed id_token");
  }
}

/** Signature (RS256 / ES256 from the provider's JWKS), issuer, audience, time. Returns the claims. */
export async function verifyIdToken(sso: SsoConfig, d: Discovery, jwt: string, now = Date.now()): Promise<Record<string, unknown>> {
  const [h, p, s] = jwt.split(".");
  if (!h || !p || !s || jwt.split(".").length !== 3) throw new SsoError("malformed id_token");
  const header = part(h);
  const alg = ALGS[String(header.alg)];
  if (!alg) throw new SsoError(`id_token algorithm ${String(header.alg)} is not accepted`);
  const pick = (keys: Jwk[]) =>
    keys.filter((k) => (header.kid === undefined || k.kid === header.kid) && (k.use === undefined || k.use === "sig") && (k.alg === undefined || k.alg === header.alg));
  let keys = pick((await getJson<{ keys: Jwk[] }>(d.jwks_uri)).keys ?? []);
  // A key the cached set does not have: the provider may have rotated. Read it again once.
  if (keys.length === 0) keys = pick((await getJson<{ keys: Jwk[] }>(d.jwks_uri, true)).keys ?? []);
  if (keys.length !== 1) throw new SsoError("no single signing key for this id_token");
  const { kid: _k, alg: _a, use: _u, key_ops: _o, ...jwk } = keys[0]!;
  const key = await crypto.subtle.importKey("jwk", jwk, alg.imp, false, ["verify"]);
  const ok = await crypto.subtle.verify(alg.ver, key, fromB64url(s), utf8(`${h}.${p}`));
  if (!ok) throw new SsoError("id_token signature is not valid");
  const c = part(p);
  if (trimTrailing(String(c.iss ?? ""), "/") !== sso.issuer) throw new SsoError("id_token issuer does not match");
  const aud = Array.isArray(c.aud) ? c.aud : [c.aud];
  if (!aud.includes(sso.clientId)) throw new SsoError("id_token is not for this server");
  if (aud.length > 1 && c.azp !== undefined && c.azp !== sso.clientId) throw new SsoError("id_token is not for this server");
  const skew = 60;
  const sec = Math.floor(now / 1000);
  if (typeof c.exp !== "number" || c.exp + skew < sec) throw new SsoError("id_token has expired");
  if (typeof c.iat === "number" && c.iat - skew > sec) throw new SsoError("id_token is from the future");
  // ASVS V9.2.1 (#1480): not before its nbf (when the provider sets one), with the same skew
  if (c.nbf !== undefined && (typeof c.nbf !== "number" || c.nbf - skew > sec)) throw new SsoError("id_token is not valid yet");
  return c;
}

/** For tests: forget cached metadata and keys. */
export const clearSsoCache = () => cache.clear();
