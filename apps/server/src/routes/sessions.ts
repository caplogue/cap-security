// ---------- sessions (signed-in devices) ----------

import { type Hono } from "hono";
import { b64Bytes } from "../util.ts";
import { type App, audit, idParam, json, requireAdmin, requireSession } from "../http.ts";
import { needPassword } from "./seckeys.ts";

export function sessionRoutes(app: Hono<App>) {
  app.get("/api/sessions", requireSession, async (c) => {
    const s = c.get("session");
    const { results } = await c.env.DB.prepare(
      "SELECT token_hash, created_at, last_seen_at, ip, ua FROM session WHERE account_id = ? ORDER BY last_seen_at DESC",
    )
      .bind(s.accountId)
      .all<{ token_hash: string; created_at: number; last_seen_at: number; ip: string | null; ua: string | null }>();
    return c.json({
      sessions: results.map((r) => ({
        id: r.token_hash, // SHA-256 of the token: names the session, cannot be used as one
        created_at: r.created_at,
        last_seen_at: r.last_seen_at,
        ip: r.ip,
        ua: r.ua,
        current: r.token_hash === s.tokenHash,
      })),
    });
  });

  /**
   * ASVS V7.5.2: ending other sessions asks for the master password (the AK) first, so a stolen
   * session cannot sign the owner out everywhere and keep the account to itself.
   * Body: { ak, id? } — with id, that one session; without, every other session.
   */
  app.post("/api/sessions/revoke", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const id = b?.id ?? null;
    if (id !== null && (typeof id !== "string" || !/^[0-9a-f]{64}$/.test(id))) return c.json({ error: "invalid session id" }, 400);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.ak, 32), "sessions_revoke");
    if (bad) return bad;
    if (id === null) {
      // RETURNING, not meta.changes: the trigger session_ended_keep (#5601) writes a row per session that goes, and D1 counts those too
      const res = await c.env.DB.prepare("DELETE FROM session WHERE account_id = ? AND token_hash <> ? RETURNING 1 AS x").bind(s.accountId, s.tokenHash).all();
      await audit(c, s.accountId, "sessions_revoke_others");
      return c.json({ revoked: res.results.length });
    }
    const res = await c.env.DB.prepare("DELETE FROM session WHERE account_id = ? AND token_hash = ?").bind(s.accountId, id).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "session_revoke");
    return c.json({ revoked: 1 });
  });

  // The old way (a session alone was enough): refused, so an older client says why instead of 404.
  const gone = requireSession;
  app.delete("/api/sessions", gone, (c) => c.json({ error: "master password required: POST /api/sessions/revoke with ak" }, 400));
  app.delete("/api/sessions/:id", gone, (c) => c.json({ error: "master password required: POST /api/sessions/revoke with ak" }, 400));

  // ---------- admin (ASVS V7.4.5): end the sessions of one account, or of everyone ----------
  // The account stays; its holder signs in again. One audit line each: on the account (it shows in their
  // history), and for "everyone" one line with no account (like invite_revoke).

  app.delete("/api/admin/accounts/:id/sessions", requireAdmin("accounts"), async (c) => {
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid account id" }, 400);
    if (!(await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE id = ?").bind(id).first())) return c.json({ error: "not found" }, 404);
    const res = await c.env.DB.prepare("DELETE FROM session WHERE account_id = ? RETURNING 1 AS x").bind(id).all();
    await audit(c, id, "admin_sessions_revoke");
    return c.json({ revoked: res.results.length });
  });

  app.delete("/api/admin/sessions", requireAdmin("accounts"), async (c) => {
    const res = await c.env.DB.prepare("DELETE FROM session RETURNING 1 AS x").all();
    await audit(c, null, "admin_sessions_revoke_all");
    return c.json({ revoked: res.results.length });
  });
}
