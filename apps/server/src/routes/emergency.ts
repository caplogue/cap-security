// ---------- emergency access (v0.7) ----------
// A grantor names a trusted contact (another account on this server) by the
// contact's code "<account id>.<public key>", and the grantor's device stores
// the VK sealed to that key. The contact may request access; once the grantor
// approves, or wait_days pass by the server's clock without a rejection, the
// server hands the sealed VK to the contact and lets the contact open the
// grantor's personal vault (view: read, takeover: read/write). The server never
// holds the VK in clear and cannot shorten the wait without the grantor.

import { type Hono } from "hono";
import { ID_RE } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { type App, audit, type C, idParam, json, requireSession } from "../http.ts";
import { isSealed, PUBLIC_KEY_RE } from "./vaults.ts";

const DAY_MS = 24 * 60 * 60 * 1000;
type EmergencyAccess = "view" | "takeover";
export interface EmergencyRow {
  access: EmergencyAccess;
  status: "idle" | "requested" | "approved";
  requested_at: number | null;
  wait_days: number;
}

/** When a pending request opens by itself (server time), or null. */
const emergencyOpensAt = (e: EmergencyRow): number | null =>
  e.status === "requested" && e.requested_at !== null ? e.requested_at + e.wait_days * DAY_MS : null;

export function emergencyGranted(e: EmergencyRow, now: number): boolean {
  if (e.status === "approved") return true;
  const at = emergencyOpensAt(e);
  return at !== null && now >= at;
}

/** idle | requested | granted, as both sides see it. */
const emergencyState = (e: EmergencyRow, now: number) => (emergencyGranted(e, now) ? "granted" : e.status === "requested" ? "requested" : "idle");

function waitDaysOf(v: unknown): number | null {
  return typeof v === "number" && Number.isInteger(v) && v >= POLICY.emergencyMinWaitDays && v <= POLICY.emergencyMaxWaitDays ? v : null;
}

/** One row the caller is part of, as grantor or grantee; 404 otherwise. */
async function emergencyRow(c: C) {
  const id = idParam(c);
  if (!id) return null;
  return c.env.DB.prepare("SELECT id, grantor_id, grantee_id, access, wait_days, status, requested_at FROM emergency_access WHERE id = ?")
    .bind(id)
    .first<EmergencyRow & { id: string; grantor_id: string; grantee_id: string }>();
}

export function emergencyRoutes(app: Hono<App>) {
  /** Contacts I trust (I am the grantor) and accounts that trust me (I am the grantee). */
  app.get("/api/emergency", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const now = Date.now();
    const [mine, theirs] = await c.env.DB.batch<EmergencyRow & { id: string; other_id: string; email: string; created_at: number; wrapped_vk?: string }>([
      c.env.DB.prepare(
        `SELECT e.id, e.grantee_id AS other_id, a.email, e.access, e.wait_days, e.status, e.requested_at, e.created_at
         FROM emergency_access e JOIN account a ON a.id = e.grantee_id WHERE e.grantor_id = ? ORDER BY e.created_at, e.id`,
      ).bind(me),
      c.env.DB.prepare(
        `SELECT e.id, e.grantor_id AS other_id, a.email, e.access, e.wait_days, e.status, e.requested_at, e.created_at, e.wrapped_vk
         FROM emergency_access e JOIN account a ON a.id = e.grantor_id WHERE e.grantee_id = ? ORDER BY e.created_at, e.id`,
      ).bind(me),
    ]);
    const view = (r: EmergencyRow & { id: string; other_id: string; email: string; created_at: number }) => ({
      id: r.id,
      account_id: r.other_id,
      email: r.email,
      access: r.access,
      wait_days: r.wait_days,
      state: emergencyState(r, now),
      requested_at: r.requested_at,
      opens_at: r.status === "approved" ? null : emergencyOpensAt(r),
      created_at: r.created_at,
    });
    return c.json({
      trusted: mine!.results.map(view),
      // The sealed VK goes to the grantee only once access is granted.
      trusted_by: theirs!.results.map((r) => ({ ...view(r), wrapped_vk: emergencyGranted(r, now) ? r.wrapped_vk : null })),
    });
  });

  /** Grantor: registers a trusted contact with the VK sealed to the contact's public key. */
  app.post("/api/emergency", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const id = typeof b?.id === "string" && ID_RE.test(b.id) ? b.id : null;
    const grantee = typeof b?.grantee_id === "string" && ID_RE.test(b.grantee_id) ? b.grantee_id : null;
    const pub = typeof b?.grantee_public_key === "string" && PUBLIC_KEY_RE.test(b.grantee_public_key) ? b.grantee_public_key : null;
    const access = b?.access === "view" || b?.access === "takeover" ? (b.access as EmergencyAccess) : null;
    const wait = waitDaysOf(b?.wait_days);
    if (!id || !grantee || !pub || !access || wait === null || !isSealed(b?.wrapped_vk)) return c.json({ error: "invalid request" }, 400);
    if (grantee === s.accountId) return c.json({ error: "you cannot be your own trusted contact" }, 400);
    // The code must name an account that holds exactly this public key: a typo
    // or a stale code is refused rather than sealed to a key nobody can open.
    const g = await c.env.DB.prepare("SELECT public_key FROM account WHERE id = ?").bind(grantee).first<{ public_key: string | null }>();
    if (!g || g.public_key !== pub) return c.json({ error: "contact not found" }, 404);
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM emergency_access WHERE grantor_id = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.maxEmergencyContacts) return c.json({ error: "too many trusted contacts" }, 409);
    const res = await c.env.DB.prepare(
      `INSERT INTO emergency_access (id, grantor_id, grantee_id, access, wait_days, wrapped_vk, status, requested_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'idle', NULL, ?) ON CONFLICT DO NOTHING`,
    )
      .bind(id, s.accountId, grantee, access, wait, b!.wrapped_vk as string, Date.now())
      .run();
    if (!res.meta.changes) return c.json({ error: "already a trusted contact" }, 409);
    await audit(c, s.accountId, "emergency_add");
    return c.json({ id, state: "idle" }, 201);
  });

  /** Grantee: asks for access. The wait starts now, by the server's clock. */
  app.post("/api/emergency/:id/request", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const r = await emergencyRow(c);
    if (!r || r.grantee_id !== me) return c.json({ error: "not found" }, 404);
    const now = Date.now();
    const res = await c.env.DB.prepare("UPDATE emergency_access SET status = 'requested', requested_at = ? WHERE id = ? AND status = 'idle'")
      .bind(now, r.id)
      .run();
    if (!res.meta.changes) return c.json({ error: "already requested" }, 409);
    await audit(c, me, "emergency_request");
    // The grantor's own log: the request is what the grantor must notice in time.
    await audit(c, r.grantor_id, "emergency_requested");
    return c.json({ state: "requested", opens_at: now + r.wait_days * DAY_MS });
  });

  /** Grantor: rejects a request (or takes back a granted one). Back to idle. */
  app.post("/api/emergency/:id/reject", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const r = await emergencyRow(c);
    if (!r || r.grantor_id !== me) return c.json({ error: "not found" }, 404);
    const res = await c.env.DB.prepare("UPDATE emergency_access SET status = 'idle', requested_at = NULL WHERE id = ? AND status <> 'idle'")
      .bind(r.id)
      .run();
    if (!res.meta.changes) return c.json({ error: "nothing to reject" }, 409);
    await audit(c, me, "emergency_reject");
    return c.json({ state: "idle" });
  });

  /** Grantor: approves a pending request without waiting. */
  app.post("/api/emergency/:id/approve", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const r = await emergencyRow(c);
    if (!r || r.grantor_id !== me) return c.json({ error: "not found" }, 404);
    const res = await c.env.DB.prepare("UPDATE emergency_access SET status = 'approved' WHERE id = ? AND status = 'requested'").bind(r.id).run();
    if (!res.meta.changes) return c.json({ error: "no pending request" }, 409);
    await audit(c, me, "emergency_approve");
    return c.json({ state: "granted" });
  });

  /** Either side ends it. The sealed VK is deleted with the row. */
  app.delete("/api/emergency/:id", requireSession, async (c) => {
    const me = c.get("session").accountId;
    const r = await emergencyRow(c);
    if (!r || (r.grantor_id !== me && r.grantee_id !== me)) return c.json({ error: "not found" }, 404);
    await c.env.DB.prepare("DELETE FROM emergency_access WHERE id = ?").bind(r.id).run();
    await audit(c, me, "emergency_remove");
    if (r.grantee_id === me) await audit(c, r.grantor_id, "emergency_removed_by_contact");
    return c.json({ ok: true });
  });
}
