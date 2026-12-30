// Remote MCP (v0.2): a small Streamable HTTP endpoint, JSON-RPC 2.0 by hand.
//
// The server holds only ciphertext and no key that opens it, so nothing a tool
// can do here reaches a password, a note, an item title or a URL. The tools
// work on what the server already knows in clear: alias addresses, sender
// domains and counts.
//
// Transport: POST /mcp with one JSON-RPC message, answered with one JSON
// object (no SSE stream: no tool needs server-initiated messages). GET and
// DELETE answer 405, as the spec allows for servers without a stream/session.
import { generateAliasLocal } from "@cap/core/alias";
import { classifySenders } from "@cap/core/leak";
import { insertAlias, listAliases, vaultHealth } from "./aliases.ts";
import type { RoutingConfig } from "./routing.ts";
import { CAP_VERSION } from "./version.ts";

export const MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] as const;
/** serverInfo.version: the released version (src/version.ts). */
export const MCP_SERVER_VERSION = CAP_VERSION;
/** Remote MCP tokens: a fixed prefix (easy to spot in a leaked file) + 256 bits base64url. */
export const MCP_TOKEN_RE = /^capmcp_[A-Za-z0-9_-]{43}$/;

export interface McpContext {
  db: D1Database;
  accountId: string;
  /** what the token may do (audit T-05): "read" has no create_alias; default "alias" = every tool */
  scope?: "read" | "alias";
  appName: string;
  /** #5426: this server's https origin: the web vault's icon-512 / icon-192 are the service's icons in serverInfo (MCP 2025-11-25). "" = none */
  origin?: string;
  /** "" = aliases are off on this server */
  aliasDomain: string;
  /** Per-alias Email Routing rules; null when a catch-all routes the domain. */
  aliasRouting?: RoutingConfig | null;
  /** The domain a new relayed alias goes on (the alias-domain pool); default aliasDomain. null = none free. */
  pickDomain?: () => Promise<string | null>;
  /** A reason the account may not make a relayed alias (e.g. its plan), or null. */
  relayRefused?: () => Promise<string | null>;
}

type Id = string | number | null;
interface Rpc {
  jsonrpc?: unknown;
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

const err = (id: Id, code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });
const ok = (id: Id, result: unknown) => ({ jsonrpc: "2.0", id, result });
const text = (v: unknown, isError = false) => ({
  content: [{ type: "text", text: typeof v === "string" ? v : JSON.stringify(v, null, 2) }],
  ...(typeof v === "string" ? {} : { structuredContent: v }),
  ...(isError ? { isError: true } : {}),
});

// Every tool carries a title and the hints (#4298), both at the top and in annotations.title for older apps.
const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

export const TOOLS = [
  {
    name: "vault_health",
    title: "Vault health (counts only)",
    description: "Counts for this vault: items, aliases, passkeys, signed-in sessions, MCP tokens, and whether a recovery code is set. No item contents.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { title: "Vault health (counts only)", ...RO },
  },
  {
    name: "list_aliases",
    title: "List email aliases",
    description: "Lists the account's email aliases with message counts and sender domains. The server does not know which site an alias belongs to.",
    inputSchema: {
      type: "object",
      properties: { include_disabled: { type: "boolean", description: "Also list disabled aliases (default true)" } },
      additionalProperties: false,
    },
    annotations: { title: "List email aliases", ...RO },
  },
  {
    name: "create_alias",
    title: "Create an email alias",
    description:
      "Creates a new random email alias that forwards to the account's destination address. It is not tied to a site until the user binds it in the vault app.",
    inputSchema: {
      type: "object",
      properties: {
        commitment: {
          type: "string",
          description: "Optional hex SHA-256(alias || 0x00 || site || 0x00 || nonce) computed by a client that knows the site; omit to create an unbound alias",
          pattern: "^[0-9a-f]{64}$",
        },
      },
      additionalProperties: false,
    },
    annotations: { title: "Create an email alias", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "leak_report",
    title: "Alias leak report",
    description:
      "For each alias, flags authenticated senders from a different registrable domain than the first authenticated sender (a sign the address was passed on). The server guesses the site; the vault app checks against the real one.",
    inputSchema: {
      type: "object",
      properties: { address: { type: "string", description: "Only this alias address" } },
      additionalProperties: false,
    },
    annotations: { title: "Alias leak report", ...RO },
  },
] as const;

/** Tools that change something: a "read" token neither sees nor calls them. */
const WRITE_TOOLS: ReadonlySet<string> = new Set(["create_alias"]);
const toolsFor = (ctx: McpContext) => (ctx.scope === "read" ? TOOLS.filter((t) => !WRITE_TOOLS.has(t.name)) : TOOLS);

async function callTool(ctx: McpContext, name: string, args: Record<string, unknown>) {
  switch (name) {
    case "vault_health":
      return text(await vaultHealth(ctx.db, ctx.accountId));
    case "list_aliases": {
      const all = await listAliases(ctx.db, ctx.accountId);
      const shown = args.include_disabled === false ? all.filter((a) => a.disabled_at === null) : all;
      return text({
        aliases: shown.map((a) => ({
          address: a.address,
          active: a.disabled_at === null,
          bound_to_site: a.bound,
          created_at: new Date(a.created_at).toISOString(),
          messages: a.messages,
          last_message_at: a.last_message_at ? new Date(a.last_message_at).toISOString() : null,
          sender_domains: a.senders.map((s) => s.domain),
        })),
      });
    }
    case "create_alias": {
      if (!ctx.aliasDomain) return text("Email aliases are not enabled on this server.", true);
      const refused = ctx.relayRefused ? await ctx.relayRefused() : null;
      if (refused) return text(refused, true);
      const domain = ctx.pickDomain ? await ctx.pickDomain() : ctx.aliasDomain;
      if (!domain) return text("no alias address is free right now; try again later", true);
      for (let i = 0; i < 3; i++) {
        const r = await insertAlias(ctx.db, ctx.accountId, generateAliasLocal(), args.commitment ?? null, domain, ctx.aliasRouting ?? null);
        if (r.ok) return text({ address: r.address, bound_to_site: r.bound });
        if (r.status !== 409) return text(r.error, true);
      }
      return text("could not find a free alias address", true);
    }
    case "leak_report": {
      const all = await listAliases(ctx.db, ctx.accountId);
      const want = typeof args.address === "string" ? args.address.trim().toLowerCase() : null;
      const reports = all
        .filter((a) => !want || a.address === want)
        .map((a) => ({ address: a.address, active: a.disabled_at === null, ...classifySenders(null, a.senders) }));
      if (want && !reports.length) return text("no such alias", true);
      return text({ leaked: reports.filter((r) => r.leaked).map((r) => r.address), aliases: reports });
    }
    default:
      return null;
  }
}

/**
 * Handles one JSON-RPC message. Returns the response object, or null for a
 * notification / response (HTTP 202, no body).
 */
export async function handleRpc(ctx: McpContext, msg: unknown): Promise<object | null> {
  if (!msg || typeof msg !== "object" || Array.isArray(msg)) return err(null, -32600, "invalid request");
  const m = msg as Rpc;
  const hasId = typeof m.id === "string" || typeof m.id === "number";
  if (m.jsonrpc !== "2.0") return err(hasId ? (m.id as Id) : null, -32600, "invalid request");
  if (typeof m.method !== "string") return hasId ? err(m.id as Id, -32600, "invalid request") : null; // a response from the client
  if (!hasId) return null; // notification (notifications/initialized, cancelled, …)
  const id = m.id as Id;
  const params = (m.params && typeof m.params === "object" && !Array.isArray(m.params) ? m.params : {}) as Record<string, unknown>;
  switch (m.method) {
    case "initialize": {
      const asked = params.protocolVersion;
      const version = (MCP_PROTOCOL_VERSIONS as readonly unknown[]).includes(asked) ? (asked as string) : MCP_PROTOCOL_VERSIONS[0];
      return ok(id, {
        protocolVersion: version,
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: "cap-security",
          title: ctx.appName,
          version: MCP_SERVER_VERSION,
          ...(ctx.origin ? { icons: [512, 192].map((n) => ({ src: `${ctx.origin}/icon-${n}.png`, mimeType: "image/png", sizes: [`${n}x${n}`] })) } : {}),
        },
        instructions:
          "Zero-knowledge vault: these tools see alias addresses, sender domains and counts only. Passwords, notes, titles and URLs are encrypted with keys this server never has.",
      });
    }
    case "ping":
      return ok(id, {});
    case "tools/list":
      return ok(id, { tools: toolsFor(ctx) });
    case "tools/call": {
      const name = params.name;
      const args = params.arguments ?? {};
      if (typeof name !== "string" || typeof args !== "object" || args === null || Array.isArray(args))
        return err(id, -32602, "invalid params");
      if (ctx.scope === "read" && WRITE_TOOLS.has(name)) return err(id, -32602, `${name} needs a token with the alias scope; this token is read-only`);
      const result = await callTool(ctx, name, args as Record<string, unknown>);
      return result ? ok(id, result) : err(id, -32602, `unknown tool: ${name}`);
    }
    default:
      return err(id, -32601, "method not found");
  }
}
