// ---------- the Android app's notifications of phone approvals (#3646, docs/PHONE_APPROVAL.md "Notifications") ----------
// The app's WebView has no Web Push, so the app registers with Firebase Cloud Messaging itself. To keep what the
// push service learns the same as with Web Push, the app also makes a P-256 key (Android Keystore) and an auth
// secret, and the server encrypts the payload to them exactly as for a browser (RFC 8291, webpush.ts encrypt).
// FCM gets one data field `p` = the ciphertext: never the text, the kind or the computer's name.
// FCM HTTP v1: an OAuth token from the operator secret FCM_SA (the Firebase project's service account JSON,
// RS256 JWT bearer grant, RFC 7523). Without FCM_SA nothing is sent and the app hides its switch.
import { out } from "./outbound.ts";
import { type PushKeys, PUSH_MAX_PER_ACCOUNT, PUSH_TTL_S, b64u, encrypt } from "./webpush.ts";

const te = new TextEncoder();
const SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const TOKEN_URL = "https://oauth2.googleapis.com/token";

export type FcmAccount = { project: string; email: string; pkcs8: Uint8Array };

/** FCM_SA: the service account JSON (project_id, client_email, private_key). null when unset or malformed (off). */
export function fcmOf(raw: string | undefined): FcmAccount | null {
  if (!raw) return null;
  try {
    const j = JSON.parse(raw) as { project_id?: unknown; client_email?: unknown; private_key?: unknown };
    if (typeof j.project_id !== "string" || !/^[a-z0-9-]{4,40}$/.test(j.project_id)) return null;
    if (typeof j.client_email !== "string" || !/^[^@\s]+@[^@\s]+$/.test(j.client_email)) return null;
    if (typeof j.private_key !== "string") return null;
    const m = /-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s\\n]+)-----END PRIVATE KEY-----/.exec(j.private_key);
    if (!m) return null;
    const b = atob(m[1]!.replace(/\\n|\s/g, ""));
    return { project: j.project_id, email: j.client_email, pkcs8: Uint8Array.from(b, (c) => c.charCodeAt(0)) };
  } catch {
    return null;
  }
}

/** The app's FCM registration token: what FCM hands out (letters, digits, - _ :), bounded. */
export const fcmTokenOk = (t: unknown): t is string => typeof t === "string" && t.length >= 20 && t.length <= 4096 && /^[A-Za-z0-9_:-]+$/.test(t);

/** RFC 7523: the signed assertion for Google's token endpoint. */
export async function assertion(a: FcmAccount, now = Date.now()) {
  const enc = (o: unknown) => b64u(te.encode(JSON.stringify(o)));
  const iat = Math.floor(now / 1000);
  const body = `${enc({ alg: "RS256", typ: "JWT" })}.${enc({ iss: a.email, scope: SCOPE, aud: TOKEN_URL, iat, exp: iat + 3600 })}`;
  const key = await crypto.subtle.importKey("pkcs8", a.pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  return `${body}.${b64u(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, te.encode(body)))}`;
}

// the access token lasts an hour; one isolate keeps it a little less
let cached: { email: string; token: string; until: number } | null = null;
export const resetFcmToken = () => void (cached = null);

async function accessToken(a: FcmAccount): Promise<string> {
  if (cached && cached.email === a.email && cached.until > Date.now()) return cached.token;
  const res = await out("fcm")(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: await assertion(a) }).toString(),
  });
  if (!res.ok) throw new Error(`fcm token ${res.status}`);
  const j = (await res.json()) as { access_token?: string; expires_in?: number };
  if (!j.access_token) throw new Error("fcm token");
  cached = { email: a.email, token: j.access_token, until: Date.now() + Math.max(60, (j.expires_in ?? 3600) - 300) * 1000 };
  return j.access_token;
}

/** The FCM v1 message: data only (the app makes the notification after decrypting), high priority, 5 minutes. */
export async function fcmMessage(token: string, keys: PushKeys, msg: Record<string, unknown>) {
  return { message: { token, data: { p: b64u(await encrypt(keys, te.encode(JSON.stringify(msg)))) }, android: { priority: "HIGH", ttl: `${PUSH_TTL_S}s` } } };
}

type AppSub = { id: string; fcm_token: string; p256dh: string; auth: string };

/** Sends `msg` to every app install of the account; an unregistered token (404, or 400 INVALID_ARGUMENT on it) removes it. Never throws. */
export async function pushApps(db: D1Database, a: FcmAccount | null, accountId: string, msg: Record<string, unknown>): Promise<{ sent: number; gone: number; failed: number }> {
  const r = { sent: 0, gone: 0, failed: 0 };
  if (!a) return r;
  const { results } = await db.prepare("SELECT id, fcm_token, p256dh, auth FROM push_app WHERE account_id = ? LIMIT ?").bind(accountId, PUSH_MAX_PER_ACCOUNT).all<AppSub>();
  if (!results.length) return r;
  let bearer: string;
  try {
    bearer = await accessToken(a);
  } catch {
    r.failed = results.length;
    return r;
  }
  const send = out("fcm");
  const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(a.project)}/messages:send`;
  await Promise.all(
    results.map(async (s) => {
      try {
        const res = await send(url, { method: "POST", headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json" }, body: JSON.stringify(await fcmMessage(s.fcm_token, s, msg)) });
        if (res.ok) {
          await db.prepare("UPDATE push_app SET last_ok_at = ? WHERE id = ?").bind(Date.now(), s.id).run();
          r.sent++;
          return;
        }
        const text = res.status === 404 || res.status === 400 ? await res.text() : "";
        if (res.status === 404 || /UNREGISTERED|registration token is not a valid/i.test(text)) {
          await db.prepare("DELETE FROM push_app WHERE id = ?").bind(s.id).run();
          r.gone++;
        } else r.failed++;
      } catch {
        r.failed++;
      }
    }),
  );
  return r;
}
