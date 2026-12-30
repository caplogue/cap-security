// ---------- phone approval for the local MCP (#2697, docs/PHONE_APPROVAL.md) ----------
// cap-mcp on a computer asks; the owner's phone, signed in to the same account and unlocked there, answers.
// The server relays and keeps nothing secret: the request is signed by the computer's identity key and holds
// no secret; the answer is sealed to the computer (unlock) or an HMAC only the vault key can make (fill).
// The asking session alone reads the answer, once; a request lapses after 5 minutes.
import { type Hono } from "hono";
import { newId } from "@cap/core/encoding";

// The shapes of packages/core/src/approve.ts (not imported: the server does no approval crypto)
type ApprovalRequest = { v: 1; detail: { kind: "unlock" | "fill" }; pc_pub: string; id_pub: string; nonce: string; sig: string; pq_pub?: string; sig2?: string };
type ApprovalAnswer = { approve: false } | { approve: true; phone_pub: string; sealed: string } | { approve: true; v: 2; phone_pub: string; ct: string; sealed: string } | { approve: true; tag: string };
import { type App, audit, json, requireSession } from "../http.ts";
import { PUSH_MAX_PER_ACCOUNT, b64u, endpointOk, keysOk, pushAccount, vapidOf } from "../webpush.ts";
import { fcmOf, fcmTokenOk, pushApps } from "../fcm.ts";

export const APPROVAL_TTL_MS = 5 * 60_000;
const MAX_PENDING = 5;
const MAX_JSON = 4096;
// v2 (#3638, cap-approval-v2): the request's X-Wing public key (1,216 bytes) and the answer's X-Wing ciphertext (1,120 bytes)
const PQ_PUB_B64 = 1622;
const PQ_CT_B64 = 1494;
const ID = /^[A-Za-z0-9_-]{16,64}$/;

const b64 = (x: unknown, max: number) => typeof x === "string" && x.length > 0 && x.length <= max && /^[A-Za-z0-9_-]+$/.test(x);
const str = (x: unknown, max: number) => x === undefined || (typeof x === "string" && x.length <= max);

/** The shape only: the phone checks the signature (approve.ts verifyApprovalRequest), the server cannot vouch for it. */
function requestOk(v: unknown): v is ApprovalRequest {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  const d = r.detail as Record<string, unknown> | undefined;
  if (r.v !== 1 || !d || typeof d !== "object" || (d.kind !== "unlock" && d.kind !== "fill")) return false;
  if (!str(d.device, 64) || !str(d.email, 254) || !str(d.item_id, 160) || !str(d.title, 200) || !str(d.field, 16)) return false;
  if (!(b64(r.pc_pub, 120) && b64(r.id_pub, 120) && b64(r.nonce, 64) && b64(r.sig, 200))) return false;
  // the v2 half is both or neither (the phone checks its size and signature)
  if (r.pq_pub === undefined && r.sig2 === undefined) return true;
  return b64(r.pq_pub, PQ_PUB_B64) && b64(r.sig2, 200);
}

function answerOf(v: unknown): ApprovalAnswer | null {
  if (!v || typeof v !== "object") return null;
  const a = v as Record<string, unknown>;
  if (a.approve === false) return { approve: false };
  if (a.approve !== true) return null;
  if (a.v === 2 && b64(a.phone_pub, 120) && b64(a.ct, PQ_CT_B64) && b64(a.sealed, 1024) && a.tag === undefined)
    return { approve: true, v: 2, phone_pub: a.phone_pub as string, ct: a.ct as string, sealed: a.sealed as string };
  if (a.v === undefined && a.ct === undefined && b64(a.phone_pub, 120) && b64(a.sealed, 1024) && a.tag === undefined) return { approve: true, phone_pub: a.phone_pub as string, sealed: a.sealed as string };
  if (b64(a.tag, 64) && a.sealed === undefined) return { approve: true, tag: a.tag as string };
  return null;
}

export function deviceApprovalRoutes(app: Hono<App>) {
  app.post("/api/approvals", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const request = b?.request;
    if (!requestOk(request) || JSON.stringify(request).length > MAX_JSON) return c.json({ error: "invalid request" }, 400);
    const now = Date.now();
    await c.env.DB.prepare("DELETE FROM device_approval WHERE account_id = ? AND expires_at < ?").bind(s.accountId, now).run();
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM device_approval WHERE account_id = ? AND status = 'pending'").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= MAX_PENDING) return c.json({ error: "too many pending approvals" }, 429);
    const id = newId();
    const expiresAt = now + APPROVAL_TTL_MS;
    await c.env.DB.prepare("INSERT INTO device_approval (id, account_id, token_hash, request, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(id, s.accountId, s.tokenHash, JSON.stringify(request), now, expiresAt)
      .run();
    await audit(c, s.accountId, `approval_request_${request.detail.kind}`);
    // #2704: the account's phones that turned notifications on hear of it (only the kind and the computer's name)
    // #3646: and the Android app's installs (FCM, the same encrypted payload)
    const vapid = vapidOf(c.env.VAPID_KEY);
    const fcm = fcmOf(c.env.FCM_SA);
    if (vapid || fcm) {
      const msg = { t: "approval", kind: request.detail.kind, device: String((request.detail as { device?: string }).device ?? "").slice(0, 64) };
      const sent = Promise.all([pushAccount(c.env.DB, vapid, s.accountId, msg, c.get("cfg").publicOrigin || new URL(c.req.url).origin), pushApps(c.env.DB, fcm, s.accountId, msg)]);
      try {
        c.executionCtx.waitUntil(sent);
      } catch {
        await sent; // no execution context (tests)
      }
    }
    return c.json({ id, expires_at: expiresAt });
  });

  // the phone: what waits for this account
  app.get("/api/approvals", requireSession, async (c) => {
    const s = c.get("session");
    const { results } = await c.env.DB.prepare(
      "SELECT id, request, created_at, expires_at FROM device_approval WHERE account_id = ? AND status = 'pending' AND expires_at >= ? ORDER BY created_at",
    )
      .bind(s.accountId, Date.now())
      .all<{ id: string; request: string; created_at: number; expires_at: number }>();
    return c.json({ approvals: results.map((r) => ({ id: r.id, created_at: r.created_at, expires_at: r.expires_at, request: JSON.parse(r.request) })) });
  });

  // the asking computer: the state, and the answer once
  app.get("/api/approvals/:id", requireSession, async (c) => {
    const s = c.get("session");
    const id = c.req.param("id");
    if (!ID.test(id)) return c.json({ error: "not found" }, 404);
    const r = await c.env.DB.prepare("SELECT status, answer, expires_at FROM device_approval WHERE id = ? AND account_id = ? AND token_hash = ?")
      .bind(id, s.accountId, s.tokenHash)
      .first<{ status: string; answer: string | null; expires_at: number }>();
    if (!r) return c.json({ status: "expired" });
    if (r.status === "pending") {
      if (r.expires_at < Date.now()) {
        await c.env.DB.prepare("DELETE FROM device_approval WHERE id = ?").bind(id).run();
        return c.json({ status: "expired" });
      }
      return c.json({ status: "pending" });
    }
    // handed out once: a second read finds nothing
    const del = await c.env.DB.prepare("DELETE FROM device_approval WHERE id = ? AND status = ?").bind(id, r.status).run();
    if (!del.meta.changes) return c.json({ status: "expired" });
    return c.json({ status: r.status, ...(r.answer ? { answer: JSON.parse(r.answer) } : {}) });
  });

  app.delete("/api/approvals/:id", requireSession, async (c) => {
    const s = c.get("session");
    await c.env.DB.prepare("DELETE FROM device_approval WHERE id = ? AND account_id = ? AND token_hash = ?").bind(c.req.param("id"), s.accountId, s.tokenHash).run();
    return c.json({ ok: true });
  });

  // the phone answers (any session of the account: only one holding the vault key can make an approval that works)
  app.post("/api/approvals/:id/answer", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const answer = answerOf(b?.answer);
    if (!answer) return c.json({ error: "invalid answer" }, 400);
    const res = await c.env.DB.prepare(
      "UPDATE device_approval SET status = ?, answer = ? WHERE id = ? AND account_id = ? AND status = 'pending' AND expires_at >= ?",
    )
      .bind(answer.approve ? "approved" : "denied", JSON.stringify(answer), c.req.param("id"), s.accountId, Date.now())
      .run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, answer.approve ? "approval_approve" : "approval_deny");
    return c.json({ ok: true });
  });

  // ---------- #2704: notifications on this phone (Web Push) ----------
  // the server's public VAPID key; null when the operator has not set VAPID_KEY (notifications off)
  app.get("/api/push/key", requireSession, (c) => {
    const v = vapidOf(c.env.VAPID_KEY);
    return c.json({ key: v ? b64u(v.pub) : null });
  });

  // this browser's push subscription (the same endpoint saved again replaces its row, also from another account)
  app.post("/api/push/subscribe", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (!vapidOf(c.env.VAPID_KEY)) return c.json({ error: "notifications are off on this server" }, 404);
    if (!endpointOk(b?.endpoint) || !keysOk(b?.keys)) return c.json({ error: "invalid subscription" }, 400);
    const keys = b.keys as { p256dh: string; auth: string };
    await c.env.DB.prepare("DELETE FROM push_sub WHERE endpoint = ?").bind(b.endpoint).run();
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM push_sub WHERE account_id = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= PUSH_MAX_PER_ACCOUNT) return c.json({ error: "too many devices with notifications" }, 429);
    await c.env.DB.prepare("INSERT INTO push_sub (id, account_id, token_hash, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .bind(newId(), s.accountId, s.tokenHash, b.endpoint, keys.p256dh, keys.auth, Date.now())
      .run();
    await audit(c, s.accountId, "push_on");
    return c.json({ ok: true });
  });

  app.post("/api/push/unsubscribe", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (typeof b?.endpoint !== "string") return c.json({ error: "invalid subscription" }, 400);
    const r = await c.env.DB.prepare("DELETE FROM push_sub WHERE account_id = ? AND endpoint = ?").bind(s.accountId, b.endpoint).run();
    if (r.meta.changes) await audit(c, s.accountId, "push_off");
    return c.json({ ok: true });
  });

  // ---------- #3646: the Android app (FCM; its WebView has no Web Push) ----------
  // whether the server sends to the app (FCM_SA set); the app hides its switch otherwise
  app.get("/api/push/app", requireSession, (c) => c.json({ on: !!fcmOf(c.env.FCM_SA) }));

  // this install's FCM token and its own P-256 key and auth secret (the payload is encrypted to them as for a browser)
  app.post("/api/push/app/subscribe", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (!fcmOf(c.env.FCM_SA)) return c.json({ error: "notifications are off on this server" }, 404);
    if (!fcmTokenOk(b?.token) || !keysOk(b?.keys)) return c.json({ error: "invalid subscription" }, 400);
    const keys = b.keys as { p256dh: string; auth: string };
    await c.env.DB.prepare("DELETE FROM push_app WHERE fcm_token = ?").bind(b.token).run();
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM push_app WHERE account_id = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= PUSH_MAX_PER_ACCOUNT) return c.json({ error: "too many devices with notifications" }, 429);
    await c.env.DB.prepare("INSERT INTO push_app (id, account_id, token_hash, fcm_token, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .bind(newId(), s.accountId, s.tokenHash, b.token, keys.p256dh, keys.auth, Date.now())
      .run();
    await audit(c, s.accountId, "push_on");
    return c.json({ ok: true });
  });

  app.post("/api/push/app/unsubscribe", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (typeof b?.token !== "string") return c.json({ error: "invalid subscription" }, 400);
    const r = await c.env.DB.prepare("DELETE FROM push_app WHERE account_id = ? AND fcm_token = ?").bind(s.accountId, b.token).run();
    if (r.meta.changes) await audit(c, s.accountId, "push_off");
    return c.json({ ok: true });
  });
}
