// Cloudflare Access in front of /api/admin/* (監査 T-14). With ADMIN_ACCESS_AUD set, every admin call
// must carry the Cf-Access-Jwt-Assertion that Access adds once the operator has signed in: an RS256
// JWT signed by one of the team's keys (https://<team>.cloudflareaccess.com/cdn-cgi/access/certs),
// for this application (aud), from this team (iss), and not expired. The bearer token is still
// checked after it: Access alone never opens the admin API.
import { fromB64url, utf8 } from "@cap/core/encoding";
import type { Config } from "./config.ts";
import { out } from "./outbound.ts";

type Access = NonNullable<Config["adminAccess"]>;
interface Jwk extends JsonWebKey {
  kid?: string;
}

const CACHE_MS = 60 * 60 * 1000;
const certs = new Map<string, { at: number; keys: Jwk[] }>();

async function keysOf(url: string, fresh: boolean): Promise<Jwk[]> {
  const hit = certs.get(url);
  if (!fresh && hit && Date.now() - hit.at < CACHE_MS) return hit.keys;
  const r = await out("access")(url, { headers: { accept: "application/json" } });
  if (!r.ok) throw new Error(`access certs answered ${r.status}`);
  const keys = ((await r.json()) as { keys?: Jwk[] }).keys;
  if (!Array.isArray(keys)) throw new Error("access certs: no keys");
  certs.set(url, { at: Date.now(), keys });
  return keys;
}

function part(s: string | undefined): Record<string, unknown> {
  try {
    const v = JSON.parse(new TextDecoder().decode(fromB64url(s ?? "")));
    return v && typeof v === "object" ? v : {};
  } catch {
    return {};
  }
}

/** The reason the assertion is refused, or null when it is good. Never throws. */
export async function checkAccessJwt(access: Access, jwt: string | undefined, now = Date.now()): Promise<string | null> {
  if (!jwt) return "missing";
  const [h, p, s, extra] = jwt.split(".");
  if (!h || !p || !s || extra !== undefined) return "malformed";
  const head = part(h);
  if (head.alg !== "RS256" || typeof head.kid !== "string") return "alg";
  const claims = part(p);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(access.aud)) return "aud";
  if (claims.iss !== access.issuer) return "iss";
  const sec = now / 1000;
  if (typeof claims.exp !== "number" || claims.exp < sec - 30) return "expired";
  if (typeof claims.nbf === "number" && claims.nbf > sec + 30) return "not yet";
  try {
    let jwk = (await keysOf(access.certsUrl, false)).find((k) => k.kid === head.kid);
    // a key Access has just rotated in: read the list once more
    if (!jwk) jwk = (await keysOf(access.certsUrl, true)).find((k) => k.kid === head.kid);
    if (!jwk || jwk.kty !== "RSA") return "kid";
    const { kid: _kid, ...pub } = jwk;
    const key = await crypto.subtle.importKey("jwk", { ...pub, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, fromB64url(s), utf8(`${h}.${p}`));
    return ok ? null : "signature";
  } catch (e) {
    console.error("access jwt", String(e).slice(0, 200));
    return "certs";
  }
}
