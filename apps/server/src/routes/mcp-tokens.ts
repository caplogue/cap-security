// ---------- remote MCP tokens (v0.2) ----------
// Created and revoked from a signed-in session. Only SHA-256(token) is stored;
// the token is shown once.

import { type Hono } from "hono";
import { newId, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { randomToken, sha256Hex } from "../util.ts";
import { type App, audit, json, requireSession } from "../http.ts";

export function mcpTokenRoutes(app: Hono<App>) {
  app.get("/api/mcp-tokens", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT id, name, created_at, last_used_at FROM mcp_token WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ id: string; name: string; created_at: number; last_used_at: number | null }>();
    return c.json({ tokens: results });
  });

  app.post("/api/mcp-tokens", requireSession, async (c) => {
    const s = c.get("session");
    const raw = (await json(c))?.name;
    const name = typeof raw === "string" ? raw.replace(/[\p{Cc}\p{Cf}]/gu, "").trim().slice(0, 64) : "";
    if (!name) return c.json({ error: "name required" }, 400);
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM mcp_token WHERE account_id = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.maxMcpTokensPerAccount) return c.json({ error: "too many tokens" }, 429);
    const token = `capmcp_${toB64url(randomToken())}`;
    const id = newId();
    await c.env.DB.prepare("INSERT INTO mcp_token (id, token_hash, account_id, name, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, NULL)")
      .bind(id, await sha256Hex(utf8(token)), s.accountId, name, Date.now())
      .run();
    await audit(c, s.accountId, "mcp_token_create");
    return c.json({ id, token, name });
  });

  app.delete("/api/mcp-tokens/:id", requireSession, async (c) => {
    const s = c.get("session");
    const res = await c.env.DB.prepare("DELETE FROM mcp_token WHERE id = ? AND account_id = ?").bind(c.req.param("id"), s.accountId).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "mcp_token_revoke");
    return c.json({ ok: true });
  });
}
