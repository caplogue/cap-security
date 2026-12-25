// ---------- Web Push for phone approvals (#2704, docs/PHONE_APPROVAL.md "Notifications") ----------
// When a computer asks (POST /api/approvals), the account's phones that turned notifications on get a push:
// "A computer (<name>) asks you to confirm". The payload is encrypted to the browser (RFC 8291, aes128gcm) and
// holds no secret: only the kind and the computer's name, which the phone also sees in the signed request.
// The push service learns that something was sent, when, and its size; never the text.
// VAPID (RFC 8292): the server signs a short JWT with VAPID_KEY (a P-256 private JWK, an operator secret).
// Without VAPID_KEY nothing is sent and the phone still finds the request when the vault is opened.
import { out } from "./outbound.ts";

const te = new TextEncoder();
export const PUSH_TTL_S = 300; // the request itself lapses after 5 minutes
export const PUSH_MAX_PER_ACCOUNT = 10;
const RS = 4096;

export const b64u = (b: ArrayBuffer | Uint8Array) => {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of u) s += String.fromCharCode(x);
  let t = btoa(s).replace(/\+/g, "-").replace(/\//g, "_");
  while (t.endsWith("=")) t = t.slice(0, -1);
  return t;
};
export const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));
const cat = (...p: Uint8Array[]) => {
  const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of p) (o.set(x, i), (i += x.length));
  return o;
};
async function hmac(key: Uint8Array, data: Uint8Array) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

export type PushKeys = { p256dh: string; auth: string };
export type VapidKey = { jwk: JsonWebKey; pub: Uint8Array };

/** VAPID_KEY: a P-256 private JWK (with x, y, d). null when unset or malformed (push off). */
export function vapidOf(raw: string | undefined): VapidKey | null {
  if (!raw) return null;
  try {
    const jwk = JSON.parse(raw) as JsonWebKey;
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y || !jwk.d) return null;
    return { jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }, pub: cat(new Uint8Array([4]), unb64u(jwk.x), unb64u(jwk.y)) };
  } catch {
    return null;
  }
}

/** The subscription's endpoint must be https on a known push service (no request to anywhere else). */
export const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^[a-z0-9-]+\.push\.services\.mozilla\.com$/, /^[a-z0-9-]+\.notify\.windows\.com$/, /^web\.push\.apple\.com$/];
export function endpointOk(endpoint: unknown): endpoint is string {
  if (typeof endpoint !== "string" || endpoint.length > 1024) return false;
  try {
    const u = new URL(endpoint);
    return u.protocol === "https:" && !u.port && !u.username && PUSH_HOSTS.some((r) => r.test(u.hostname.toLowerCase()));
  } catch {
    return false;
  }
}
export function keysOk(k: unknown): k is PushKeys {
  if (!k || typeof k !== "object") return false;
  const { p256dh, auth } = k as Record<string, unknown>;
  if (typeof p256dh !== "string" || typeof auth !== "string" || !/^[A-Za-z0-9_-]+$/.test(p256dh + auth)) return false;
  try {
    const p = unb64u(p256dh);
    return p.length === 65 && p[0] === 4 && unb64u(auth).length === 16;
  } catch {
    return false;
  }
}

/** RFC 8291 + RFC 8188: one record, aes128gcm. `asKeys` only for tests (a fixed sender key). */
export async function encrypt(keys: PushKeys, plaintext: Uint8Array, salt = crypto.getRandomValues(new Uint8Array(16)), asKeys?: CryptoKeyPair) {
  const ua = unb64u(keys.p256dh);
  const auth = unb64u(keys.auth);
  const as = asKeys ?? ((await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair);
  const asPub = new Uint8Array((await crypto.subtle.exportKey("raw", as.publicKey)) as ArrayBuffer);
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey } as unknown as SubtleCryptoDeriveKeyAlgorithm, as.privateKey, 256));
  const ikm = await hmac(await hmac(auth, ecdh), cat(te.encode("WebPush: info\0"), ua, asPub, new Uint8Array([1])));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, te.encode("Content-Encoding: aes128gcm\0\x01"))).slice(0, 16);
  const nonce = (await hmac(prk, te.encode("Content-Encoding: nonce\0\x01"))).slice(0, 12);
  if (plaintext.length + 1 + 16 > RS) throw new Error("push payload too large");
  const k = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, k, cat(plaintext, new Uint8Array([2]))));
  const head = new Uint8Array(21);
  head.set(salt, 0);
  new DataView(head.buffer).setUint32(16, RS);
  head[20] = asPub.length;
  return cat(head, asPub, ct);
}

/** RFC 8292: vapid t=<ES256 JWT for the push service's origin>, k=<public key>. */
export async function vapidAuth(v: VapidKey, endpoint: string, subject: string, now = Date.now()) {
  const enc = (o: unknown) => b64u(te.encode(JSON.stringify(o)));
  const body = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: subject })}`;
  const key = await crypto.subtle.importKey("jwk", v.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(body));
  return `vapid t=${body}.${b64u(sig)}, k=${b64u(v.pub)}`;
}

type Sub = { id: string; endpoint: string; p256dh: string; auth: string };

/** Sends `msg` to every subscription of the account; a 404/410 removes that subscription. Never throws. */
export async function pushAccount(db: D1Database, v: VapidKey | null, accountId: string, msg: Record<string, unknown>, subject: string): Promise<{ sent: number; gone: number; failed: number }> {
  const r = { sent: 0, gone: 0, failed: 0 };
  if (!v) return r;
  const { results } = await db.prepare("SELECT id, endpoint, p256dh, auth FROM push_sub WHERE account_id = ? LIMIT ?").bind(accountId, PUSH_MAX_PER_ACCOUNT).all<Sub>();
  const fetchPush = out("push");
  const data = te.encode(JSON.stringify(msg));
  await Promise.all(
    results.map(async (s) => {
      try {
        if (!endpointOk(s.endpoint)) throw new Error("endpoint");
        const res = await fetchPush(s.endpoint, {
          method: "POST",
          headers: { "content-encoding": "aes128gcm", "content-type": "application/octet-stream", ttl: String(PUSH_TTL_S), urgency: "high", authorization: await vapidAuth(v, s.endpoint, subject) },
          body: await encrypt(s, data),
        });
        if (res.status === 404 || res.status === 410) {
          await db.prepare("DELETE FROM push_sub WHERE id = ?").bind(s.id).run();
          r.gone++;
        } else if (res.ok) {
          await db.prepare("UPDATE push_sub SET last_ok_at = ? WHERE id = ?").bind(Date.now(), s.id).run();
          r.sent++;
        } else r.failed++;
      } catch {
        r.failed++;
      }
    }),
  );
  return r;
}
