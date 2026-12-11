// ---------- remote MCP tokens (v0.2) ----------
// Created and revoked from a signed-in session. Only SHA-256(token) is stored;
// the token is shown once.
//
// Audit T-05: making a token asks for the master password again (ak, as for a
// security key), and a token has a lifetime (1–365 days, default 90) and a
// scope: "alias" (every tool) or "read" (no create_alias). Tokens made before
// this have expires_at NULL (no end) and scope "alias", and keep working.

import { notifyAccount } from "../notify.ts";
import { type Hono } from "hono";
import { newId, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { b64Bytes, randomToken, sha256Hex } from "../util.ts";
import { type App, audit, json, requireSession } from "../http.ts";
import { needPassword } from "./seckeys.ts";

export const MCP_SCOPES = ["read", "alias"] as const;
export type McpScope = (typeof MCP_SCOPES)[number];
const DAY_MS = 24 * 60 * 60 * 1000;

export function mcpTokenRoutes(app: Hono<App>) {
  app.get("/api/mcp-tokens", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT id, name, created_at, last_used_at, expires_at, scope FROM mcp_token WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ id: string; name: string; created_at: number; last_used_at: number | null; expires_at: number | null; scope: McpScope }>();
    return c.json({ tokens: results });
  });

  app.post("/api/mcp-tokens", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const raw = b?.name;
    const name = typeof raw === "string" ? raw.replace(/[\p{Cc}\p{Cf}]/gu, "").trim().slice(0, 64) : "";
    if (!name) return c.json({ error: "name required" }, 400);
    const days: unknown = b?.days === undefined ? POLICY.mcpTokenDefaultDays : b.days;
    if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > POLICY.mcpTokenMaxDays)
      return c.json({ error: `days must be 1 to ${POLICY.mcpTokenMaxDays}` }, 400);
    const scope = b?.scope === undefined ? "alias" : b.scope;
    if (!(MCP_SCOPES as readonly unknown[]).includes(scope)) return c.json({ error: "scope must be read or alias" }, 400);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.ak, 32), "mcp_token_create");
    if (bad) return bad;
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM mcp_token WHERE account_id = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.maxMcpTokensPerAccount) return c.json({ error: "too many tokens" }, 429);
    const token = `capmcp_${toB64url(randomToken())}`;
    const id = newId();
    const now = Date.now();
    const expiresAt = now + days * DAY_MS;
    await c.env.DB.prepare("INSERT INTO mcp_token (id, token_hash, account_id, name, created_at, last_used_at, expires_at, scope) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)")
      .bind(id, await sha256Hex(utf8(token)), s.accountId, name, now, expiresAt, scope)
      .run();
    await audit(c, s.accountId, "mcp_token_create");
    await notifyAccount(c, s.accountId, "mcp_token_create");
    return c.json({ id, token, name, expires_at: expiresAt, scope });
  });

  app.delete("/api/mcp-tokens/:id", requireSession, async (c) => {
    const s = c.get("session");
    const res = await c.env.DB.prepare("DELETE FROM mcp_token WHERE id = ? AND account_id = ?").bind(c.req.param("id"), s.accountId).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "mcp_token_revoke");
    return c.json({ ok: true });
  });
}
