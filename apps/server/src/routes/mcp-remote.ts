// ---------- remote MCP endpoint (Streamable HTTP, JSON responses only) ----------

import { type Hono } from "hono";
import { utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { handleRpc, MCP_PROTOCOL_VERSIONS, MCP_TOKEN_RE } from "../mcp.ts";
import { sha256Hex } from "../util.ts";
import type { McpScope } from "./mcp-tokens.ts";
import { pickAliasDomain } from "../aliaspool.ts";
import { relayCount } from "../aliases.ts";
import { edition } from "../edition.ts";
import { type App, audit, auditCounted, claimAttempt, failAttempt, ipOf, overLimit, perIpKey, unauthorized, withIpKey } from "../http.ts";

export function mcpRemoteRoutes(app: Hono<App>) {
  app.post("/mcp", async (c) => {
    const cfg = c.get("cfg");
    // DNS-rebinding guard from the MCP spec: a page on another origin must not drive this.
    const origin = c.req.header("origin");
    if (origin && origin !== new URL(cfg.publicOrigin || c.req.url).origin) return c.json({ error: "forbidden origin" }, 403);
    const ip = ipOf(c);
    const now = Date.now();
    const token = /^Bearer (\S{1,128})$/.exec(c.req.header("authorization") ?? "")?.[1] ?? "";
    // Through the onion relay failures count per presented token (tokens are 256-bit random, so this
    // does not help guessing), not for all Tor users together.
    const failKeys = withIpKey(ip, [await perIpKey(c, "mcpfail", token), POLICY.mcpAuthFailMaxPerIp]);
    if ((await claimAttempt(c, failKeys, now)) > 0) return c.json({ error: "too many attempts" }, 429);
    const tokenHash = MCP_TOKEN_RE.test(token) ? await sha256Hex(utf8(token)) : null;
    const row = tokenHash
      ? await c.env.DB.prepare(
          "SELECT t.id, t.account_id, t.last_used_at, t.expires_at, t.scope FROM mcp_token t JOIN account a ON a.id = t.account_id WHERE t.token_hash = ? AND a.disabled_at IS NULL",
        )
          .bind(tokenHash)
          .first<{ id: string; account_id: string; last_used_at: number | null; expires_at: number | null; scope: McpScope }>()
      : null;
    if (!row) {
      await failAttempt(c, failKeys, now);
      // ASVS V16.3.1 (#1499): every failed token sign-in is a row (bounded by mcpAuthFailMaxPerIp, then 429)
      await audit(c, null, "mcp_auth_fail");
      return unauthorized(c, { "WWW-Authenticate": 'Bearer realm="mcp"' });
    }
    // audit T-05: a token past its end is refused like an unknown one (RFC 6750 invalid_token)
    if (row.expires_at !== null && row.expires_at <= now) {
      await audit(c, row.account_id, "mcp_auth_expired");
      return unauthorized(c, { "WWW-Authenticate": 'Bearer realm="mcp", error="invalid_token", error_description="token expired"' });
    }
    if (await overLimit(c, `mcp:${row.id}`, POLICY.mcpMaxPerToken)) return c.json({ error: "too many requests" }, 429);
    const pv = c.req.header("mcp-protocol-version");
    if (pv && !(MCP_PROTOCOL_VERSIONS as readonly string[]).includes(pv)) return c.json({ error: "unsupported MCP-Protocol-Version" }, 400);
    if (!row.last_used_at || now - row.last_used_at > POLICY.sessionTouchMs) {
      await c.env.DB.prepare("UPDATE mcp_token SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
    }
    // the successful token sign-ins, counted per token (1st, 10th, 100th, … in 15 minutes)
    await auditCounted(c, row.account_id, "mcp_auth", row.id);
    let msg: unknown;
    try {
      msg = await c.req.json();
    } catch {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }, 400);
    }
    const out = await handleRpc(
      {
        db: c.env.DB,
        accountId: row.account_id,
        scope: row.scope,
        appName: cfg.appName,
        aliasDomain: cfg.aliasDomain,
        aliasRouting: cfg.aliasRouting,
        pickDomain: () => pickAliasDomain(c.env.DB, cfg),
        // the same plan limit as POST /api/aliases
        relayRefused: async () =>
          (await edition.overLimit(c.env.DB, cfg, row.account_id, "relayAliases", await relayCount(c.env.DB, row.account_id)))
            ? "Relayed aliases need the Premium plan."
            : null,
      },
      msg,
    );
    if (!out) return c.body(null, 202);
    if ((msg as { method?: unknown } | null)?.method === "tools/call") await audit(c, row.account_id, "mcp_tool_call");
    return c.json(out);
  });

  // No server-initiated stream and no MCP session to end.
  app.on(["GET", "DELETE"], "/mcp", (c) => c.json({ error: "method not allowed" }, 405, { Allow: "POST" }));
}
