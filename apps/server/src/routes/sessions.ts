// ---------- sessions (signed-in devices) ----------

import { type Hono } from "hono";
import { type App, audit, requireSession } from "../http.ts";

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

  app.delete("/api/sessions", requireSession, async (c) => {
    const s = c.get("session");
    const res = await c.env.DB.prepare("DELETE FROM session WHERE account_id = ? AND token_hash <> ?").bind(s.accountId, s.tokenHash).run();
    await audit(c, s.accountId, "sessions_revoke_others");
    return c.json({ revoked: res.meta.changes });
  });

  app.delete("/api/sessions/:id", requireSession, async (c) => {
    const s = c.get("session");
    const id = c.req.param("id");
    if (!/^[0-9a-f]{64}$/.test(id)) return c.json({ error: "invalid session id" }, 400);
    const res = await c.env.DB.prepare("DELETE FROM session WHERE account_id = ? AND token_hash = ?").bind(s.accountId, id).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "session_revoke");
    return c.json({ revoked: 1 });
  });
}
