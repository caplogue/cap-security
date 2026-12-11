// Audit T-05: remote MCP tokens ask for the master password again when made, have a lifetime
// (1–365 days, default 90) and a scope ("alias" = every tool, "read" = no create_alias).
// Tokens made before (expires_at NULL, scope defaulted to "alias") keep working.
import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, toB64url } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "mcp token test master password, long enough";
const DAY = 24 * 60 * 60 * 1000;

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : 0));

async function account(tag: string) {
  const email = `mcptok-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const rpc = (token: string, body: unknown) =>
  fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
const toolNames = async (token: string) =>
  ((await (await rpc(token, { jsonrpc: "2.0", id: 1, method: "tools/list" })).json()).result.tools as { name: string }[]).map((t) => t.name).sort();
const callTool = async (token: string, name: string) => (await rpc(token, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: {} } })).json();

describe("MCP tokens (audit T-05)", () => {
  it("making a token needs the master password: none 400, wrong 403", async () => {
    const { c, email } = await account("ak");
    const post = (body: Record<string, unknown>) =>
      fetch(`${baseUrl}/api/mcp-tokens`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${c.token}` }, body: JSON.stringify(body) });
    expect((await post({ name: "agent" })).status).toBe(400);
    expect((await post({ name: "agent", ak: "not base64 of 32 bytes" })).status).toBe(400);
    expect((await post({ name: "agent", ak: toB64url(new Uint8Array(randomBytes(32))) })).status).toBe(403);
    expect(await status(c.createMcpToken("agent", email, "not the master password"))).toBe(403);
    expect((await c.listMcpTokens()).tokens).toEqual([]);
    // the failed tries are in the audit log
    const kinds = sql<{ kind: string }>(`SELECT kind FROM audit WHERE account_id = '${c.accountId}'`).map((r) => r.kind);
    expect(kinds.filter((k) => k === "mcp_token_create_fail").length).toBe(2);
    expect(kinds).not.toContain("mcp_token_create");
  });

  it("days 1–365 (default 90) and scope read | alias; anything else is 400", async () => {
    const { c, email } = await account("days");
    for (const bad of [{ days: 0 }, { days: 366 }, { days: 1.5 }, { days: "30" }, { scope: "admin" }, { scope: null }] as const) {
      expect(await status(c.createMcpToken("x", email, pw, bad as never))).toBe(400);
    }
    const before = Date.now();
    const def = await c.createMcpToken("default", email, pw);
    expect(def.scope).toBe("alias");
    expect(def.expires_at).toBeGreaterThanOrEqual(before + 90 * DAY);
    expect(def.expires_at).toBeLessThan(before + 90 * DAY + 60_000);
    const week = await c.createMcpToken("week", email, pw, { days: 7, scope: "read" });
    expect(week.scope).toBe("read");
    expect(week.expires_at).toBeLessThan(before + 7 * DAY + 60_000);
    const listed = (await c.listMcpTokens()).tokens;
    expect(listed).toEqual([
      expect.objectContaining({ id: def.id, scope: "alias", expires_at: def.expires_at }),
      expect.objectContaining({ id: week.id, scope: "read", expires_at: week.expires_at }),
    ]);
    expect(sql<{ kind: string }>(`SELECT kind FROM audit WHERE account_id = '${c.accountId}' AND kind = 'mcp_token_create'`)).toHaveLength(2);
  });

  it("a token past its end gets 401 with WWW-Authenticate invalid_token", async () => {
    const { c, email } = await account("expired");
    const { id, token } = await c.createMcpToken("agent", email, pw, { days: 1 });
    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(200);
    sql(`UPDATE mcp_token SET expires_at = ${Date.now() - 1000} WHERE id = '${id}'`);
    const r = await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" });
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toMatch(/^Bearer realm="mcp", error="invalid_token"/);
    expect((await rpc(token, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "vault_health", arguments: {} } })).status).toBe(401);
    // still listed (so the owner sees it ran out) and revocable
    expect((await c.listMcpTokens()).tokens.map((t) => t.id)).toEqual([id]);
    await c.revokeMcpToken(id);
  });

  it("a read token does not see create_alias and is refused when it calls it; an alias token can", async () => {
    const { c, email } = await account("scope");
    await c.setAliasDestination("me@example.org");
    const read = (await c.createMcpToken("reader", email, pw, { scope: "read" })).token;
    const full = (await c.createMcpToken("maker", email, pw, { scope: "alias" })).token;

    expect(await toolNames(read)).toEqual(["leak_report", "list_aliases", "vault_health"]);
    expect(await toolNames(full)).toEqual(["create_alias", "leak_report", "list_aliases", "vault_health"]);

    const refused = await callTool(read, "create_alias");
    expect(refused.result).toBeUndefined();
    expect(refused.error.code).toBe(-32602);
    expect(refused.error.message).toMatch(/read-only/);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM alias WHERE account_id = '${c.accountId}'`)[0]!.n).toBe(0);
    // reading still works with it
    expect((await callTool(read, "vault_health")).result.structuredContent).toMatchObject({ aliases_active: 0, mcp_tokens: 2 });

    const made = await callTool(full, "create_alias");
    expect(made.result.structuredContent.address).toMatch(/@/);
    expect((await callTool(read, "list_aliases")).result.structuredContent.aliases).toHaveLength(1);
  });

  it("a token made before the migration (no expires_at, default scope) works as before", async () => {
    const { c } = await account("old");
    const token = `capmcp_${toB64url(new Uint8Array(randomBytes(32)))}`;
    const hash = createHash("sha256").update(token).digest("hex");
    const id = `old-${Date.now()}`;
    // the INSERT the server made before audit T-05 (no expires_at, no scope)
    sql(`INSERT INTO mcp_token (id, token_hash, account_id, name, created_at, last_used_at) VALUES ('${id}', '${hash}', '${c.accountId}', 'old agent', ${Date.now()}, NULL)`);
    expect(sql<{ expires_at: number | null; scope: string }>(`SELECT expires_at, scope FROM mcp_token WHERE id = '${id}'`)).toEqual([{ expires_at: null, scope: "alias" }]);
    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(200);
    expect(await toolNames(token)).toContain("create_alias");
    expect((await c.listMcpTokens()).tokens).toEqual([expect.objectContaining({ id, name: "old agent", expires_at: null, scope: "alias" })]);
  });
});
