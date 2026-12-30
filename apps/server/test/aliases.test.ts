// v0.3 aliases, v0.4 leak data and v0.2 remote MCP against the real Worker (wrangler dev, local D1).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ALIAS_LOCAL_RE, ApiError, CapClient, aliasCommitment, classifySenders, siteOf } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();

const baseUrl = inject("baseUrl");
const inviteUrl = inject("inviteUrl");
const DOMAIN = "alias.example.com";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

const pw = "a long enough master password for tests";
const emails = new WeakMap<CapClient, string>();

async function signedIn(prefix: string): Promise<CapClient> {
  const email = `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  emails.set(c, email);
  return c;
}

/** A remote MCP token (the master password is asked again: audit T-05). */
const mcpToken = (c: CapClient, name: string) => c.createMcpToken(name, emails.get(c)!, pw);

const auth = (c: CapClient) => ({ authorization: `Bearer ${c.token}` });

/** Delivers a raw message to the Worker's email handler (wrangler dev's local email endpoint). */
async function deliver(to: string, from: string, authResults: string | null) {
  const raw = [
    `From: ${from}`,
    `To: ${to}`,
    ...(authResults ? [`Authentication-Results: ${authResults}`] : []),
    "Subject: hello",
    `Message-ID: <${Math.random().toString(36).slice(2)}@example.net>`,
    "Date: Mon, 1 Dec 2025 00:00:00 +0000",
    "Content-Type: text/plain",
    "",
    "hi",
    "",
  ].join("\r\n");
  const envFrom = /<([^>]+)>/.exec(from)?.[1] ?? from;
  const r = await fetch(`${baseUrl}/cdn-cgi/handler/email?from=${encodeURIComponent(envFrom)}&to=${encodeURIComponent(to)}`, {
    method: "POST",
    body: raw,
  });
  return r;
}

describe("aliases", () => {
  it("relay aliases are off (404) when ALIAS_DOMAIN is empty; the list stays (own-mail aliases need no relay)", async () => {
    const h = await (await fetch(`${inviteUrl}/api/health`)).json();
    expect(h.aliases).toBe(false);
    expect((await fetch(`${inviteUrl}/api/aliases`)).status).toBe(401);
    for (const [m, p] of [["GET", "/api/aliases/settings"], ["POST", "/api/aliases"]] as const) {
      const r = await fetch(inviteUrl + p, { method: m, headers: { "content-type": "application/json" }, body: m === "POST" ? "{}" : undefined });
      expect(r.status).toBe(404);
    }
    expect((await (await fetch(`${baseUrl}/api/health`)).json()).aliases).toBe(true);
  });

  it("need a session", async () => {
    expect((await fetch(`${baseUrl}/api/aliases`)).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/mcp-tokens`)).status).toBe(401);
  });

  it("create (bound and unbound) → list → bind → disable/enable", async () => {
    const c = await signedIn("alias");
    expect(await c.aliasSettings()).toEqual({ enabled: true, domain: DOMAIN, destination: null, relay: false, destination_verified: null, link_sent_at: null });
    // a destination on the alias domain would loop
    expect(await status(c.setAliasDestination(`x@${DOMAIN}`))).toBe(400);
    expect(await status(c.setAliasDestination("not an address"))).toBe(400);
    await c.setAliasDestination("Me@Example.org");
    expect((await c.aliasSettings()).destination).toBe("me@example.org");

    const bound = await c.createAlias("https://login.example.net/");
    expect(bound.address.endsWith(`@${DOMAIN}`)).toBe(true);
    expect(bound.address.split("@")[0]).toMatch(ALIAS_LOCAL_RE);
    expect(bound.alias_nonce).toMatch(/^[A-Za-z0-9_-]{22}$/);
    const unbound = await c.createAlias();
    expect(unbound.alias_nonce).toBeNull();

    // the server stores the commitment, never the site
    const [row] = sql<{ commitment: string; bound: number }>(`SELECT commitment, bound FROM alias WHERE id = '${bound.id}'`);
    expect(row!.bound).toBe(1);
    expect(row!.commitment).toBe(await aliasCommitment(bound.address, "example.net", bound.alias_nonce!));
    const dump = JSON.stringify(sql(`SELECT * FROM alias WHERE id = '${bound.id}'`));
    expect(dump).not.toContain("example.net");
    expect(dump).not.toContain("login.example");

    const list = (await c.listAliases()).aliases;
    expect(list.map((a) => [a.address, a.bound])).toEqual(
      expect.arrayContaining([[bound.address, true], [unbound.address, false]]),
    );

    // bind once; the second time is refused
    const nonce = await c.bindAlias(unbound.id, unbound.address, "https://shop.example.org/");
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(await status(c.bindAlias(unbound.id, unbound.address, "https://shop.example.org/"))).toBe(409);

    // malformed input
    const raw = (body: unknown) =>
      fetch(`${baseUrl}/api/aliases`, { method: "POST", headers: { "content-type": "application/json", ...auth(c) }, body: JSON.stringify(body) });
    expect((await raw({ local: "Not-Valid" })).status).toBe(400);
    expect((await raw({ local: "maple.otter.k3x9", commitment: "xyz" })).status).toBe(400);
    // the same address twice is a conflict
    const local = bound.address.split("@")[0];
    expect((await raw({ local })).status).toBe(409);

    await c.setAliasDisabled(bound.id, true);
    expect((await c.listAliases()).aliases.find((a) => a.id === bound.id)!.disabled_at).toBeGreaterThan(0);
    await c.setAliasDisabled(bound.id, false);
    expect((await c.listAliases()).aliases.find((a) => a.id === bound.id)!.disabled_at).toBeNull();
  });

  it("are private to their account", async () => {
    const a = await signedIn("owner");
    const b = await signedIn("other");
    const al = await a.createAlias();
    expect((await b.listAliases()).aliases).toEqual([]);
    expect(await status(b.setAliasDisabled(al.id, true))).toBe(404);
    expect(await status(b.bindAlias(al.id, al.address, "https://example.com/"))).toBe(409);
    expect((await a.listAliases()).aliases[0]!.disabled_at).toBeNull();
  });
});

describe("email handler", () => {
  const CF = "mx.cloudflare.net";

  it("forwards, records sender domains and rejects disabled/unknown aliases", async () => {
    const c = await signedIn("mail");
    await c.setAliasDestination("me@example.org");
    const al = await c.createAlias("https://www.example.com/");

    const ok = `${CF}; dkim=pass header.d=example.com; spf=pass smtp.mailfrom=b@example.com; dmarc=pass header.from=example.com`;
    const r1 = await deliver(al.address, "Shop <news@mail.example.com>", ok);
    expect(r1.status).toBeLessThan(500);
    // an authenticated third party → a leak
    await deliver(al.address, "Deals <promo@broker.example.net>", `${CF}; dkim=pass header.d=broker.example.net; dmarc=pass header.from=broker.example.net`);
    // a forged From with no authentication → never a leak
    await deliver(al.address, "Bank <alerts@example.org>", `${CF}; dkim=none; spf=none; dmarc=none`);
    // a sender's own Authentication-Results header is ignored
    await deliver(al.address, "Fake <x@fake.example.net>", "mx.example.net; dkim=pass header.d=fake.example.net; dmarc=pass");

    const msgs = sql<{ domain: string; action: string; auth: string }>(
      `SELECT domain, action, auth FROM alias_message WHERE alias_id = '${al.id}' ORDER BY at, rowid`,
    );
    expect(msgs.map((m) => [m.domain, m.auth])).toEqual([
      ["mail.example.com", "verified"],
      ["broker.example.net", "verified"],
      ["example.org", "none"],
      ["fake.example.net", "none"],
    ]);
    for (const m of msgs) expect(["forwarded", "failed"]).toContain(m.action);

    const info = (await c.listAliases()).aliases.find((a) => a.id === al.id)!;
    expect(info.messages).toBe(4);
    const report = classifySenders("https://www.example.com/", info.senders);
    expect(report.leaked).toBe(true);
    expect(Object.fromEntries(report.findings.map((f) => [f.domain, f.verdict]))).toEqual({
      "mail.example.com": "expected",
      "broker.example.net": "leak",
      "example.org": "unverified",
      "fake.example.net": "unverified",
    });
    expect(siteOf("https://www.example.com/")).toBe("example.com");

    // disabled: rejected, still counted
    await c.setAliasDisabled(al.id, true);
    await deliver(al.address, "Shop <news@mail.example.com>", ok);
    const last = sql<{ action: string }>(`SELECT action FROM alias_message WHERE alias_id = '${al.id}' ORDER BY at DESC, rowid DESC LIMIT 1`);
    expect(last[0]!.action).toBe("rejected");

    // unknown alias: nothing stored
    const before = sql<{ n: number }>("SELECT COUNT(*) AS n FROM alias_message")[0]!.n;
    await deliver(`nobody.here.zz99@${DOMAIN}`, "Shop <news@example.com>", ok);
    expect(sql<{ n: number }>("SELECT COUNT(*) AS n FROM alias_message")[0]!.n).toBe(before);
  });
});

describe("remote MCP", () => {
  const rpc = (token: string | null, body: unknown, headers: Record<string, string> = {}) =>
    fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });

  it("tokens: create (shown once, only the hash stored) → list → revoke", async () => {
    const c = await signedIn("mcp");
    expect(await status(mcpToken(c, ""))).toBe(400);
    const { id, token } = await mcpToken(c, "laptop\u0007 agent");
    expect(token).toMatch(/^capmcp_[A-Za-z0-9_-]{43}$/);
    const listed = (await c.listMcpTokens()).tokens;
    expect(listed).toEqual([expect.objectContaining({ id, name: "laptop agent", last_used_at: null, scope: "alias" })]);
    expect(JSON.stringify(listed)).not.toContain(token);
    const [row] = sql<{ token_hash: string }>(`SELECT token_hash FROM mcp_token WHERE id = '${id}'`);
    expect(row!.token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(sql(`SELECT * FROM mcp_token WHERE id = '${id}'`))).not.toContain(token);

    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(200);
    await c.revokeMcpToken(id);
    expect(await status(c.revokeMcpToken(id))).toBe(404);
    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(401);
  });

  it("speaks JSON-RPC and never returns secrets", async () => {
    const c = await signedIn("mcpcall");
    await c.setAliasDestination("me@example.org");
    await c.putItem("01" + "A".repeat(24), 0, { title: "Bank", username: "me", password: "hunter2-very-secret", url: "https://bank.example.com/" });
    const { token } = await mcpToken(c, "agent");

    expect((await rpc(null, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(401);
    expect((await rpc("capmcp_" + "x".repeat(43), { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(401);
    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "https://evil.example.net" })).status).toBe(403);
    expect((await rpc(token, { jsonrpc: "2.0", id: 1, method: "ping" }, { "mcp-protocol-version": "1999-01-01" })).status).toBe(400);
    expect((await fetch(`${baseUrl}/mcp`)).status).toBe(405);
    expect((await rpc(token, "{not json")).status).toBe(400);
    expect((await rpc(token, { jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);

    const init = await (await rpc(token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })).json();
    expect(init.result.protocolVersion).toBe("2025-06-18");
    expect(init.result.capabilities.tools).toBeDefined();
    // #5426: the service's icons (the web vault's icon-512 / icon-192 on this server's origin)
    const icons = init.result.serverInfo.icons as { src: string; mimeType: string; sizes: string[] }[];
    expect(icons.map((i) => i.sizes[0])).toEqual(["512x512", "192x192"]);
    for (const i of icons) expect(i.src, i.sizes[0]).toMatch(/^https?:\/\/[^/]+\/icon-(512|192)\.png$/);

    const tools = await (await rpc(token, { jsonrpc: "2.0", id: 2, method: "tools/list" })).json();
    expect(tools.result.tools.map((t: { name: string }) => t.name).sort()).toEqual(["create_alias", "leak_report", "list_aliases", "vault_health"]);
    // #4298: all 4 tools carry a title and the three hints; only create_alias writes
    for (const t of tools.result.tools as { name: string; title?: string; annotations?: Record<string, unknown> }[]) {
      expect(typeof t.title, t.name).toBe("string");
      expect(t.annotations?.title, t.name).toBe(t.title);
      for (const k of ["readOnlyHint", "destructiveHint", "openWorldHint"]) expect(typeof t.annotations?.[k], `${t.name}.${k}`).toBe("boolean");
      expect(t.annotations?.readOnlyHint, t.name).toBe(t.name !== "create_alias");
      expect(t.annotations?.destructiveHint, t.name).toBe(false);
    }

    const call = async (name: string, args: Record<string, unknown> = {}) =>
      (await (await rpc(token, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name, arguments: args } })).json()).result;

    const created = await call("create_alias");
    expect(created.structuredContent.address).toMatch(new RegExp(`@${DOMAIN.replace(/\./g, "\\.")}$`));
    expect(created.structuredContent.bound_to_site).toBe(false);

    const health = await call("vault_health");
    expect(health.structuredContent).toMatchObject({ items: 1, aliases_active: 1, aliases_disabled: 0, mcp_tokens: 1, alias_destination_set: true });

    const list = await call("list_aliases");
    expect(list.structuredContent.aliases).toHaveLength(1);
    const leaks = await call("leak_report");
    expect(leaks.structuredContent.leaked).toEqual([]);
    expect((await call("leak_report", { address: "nobody.here.zz99@" + DOMAIN })).isError).toBe(true);

    const everything = JSON.stringify([init, tools, created, health, list, leaks]);
    for (const secret of ["hunter2", "Bank", "bank.example.com", "me@example.org"]) expect(everything).not.toContain(secret);

    const unknown = await (await rpc(token, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "export_vault", arguments: {} } })).json();
    expect(unknown.error.code).toBe(-32602);
    const nomethod = await (await rpc(token, { jsonrpc: "2.0", id: 5, method: "resources/list" })).json();
    expect(nomethod.error.code).toBe(-32601);

    // tool calls are audited (no arguments, no addresses)
    const kinds = sql<{ kind: string }>(`SELECT kind FROM audit WHERE account_id = (SELECT account_id FROM mcp_token WHERE name = 'agent' ORDER BY created_at DESC LIMIT 1)`);
    expect(kinds.filter((k) => k.kind === "mcp_tool_call").length).toBeGreaterThanOrEqual(5);
  });
});
