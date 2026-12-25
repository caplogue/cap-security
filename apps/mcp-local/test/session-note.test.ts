// #3362: cap-mcp says first that the sign-in expired, which version runs, and why the phone was not asked.
// Against a stub server (no wrangler): it answers each path with what the case needs.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createCapMcp } from "../src/server.ts";
import { Vault } from "../src/vault.ts";

const TOKEN = "stub-session-token-must-not-leak-0123456789";
/** path → [status, error word]; anything not listed is 404 */
let answers: Record<string, [number, string]> = {};
/** a token the server no longer takes */
let dead = "";
const seen: string[] = [];
let srv: Server;
let base = "";
let capDir = "";
const logs: string[] = [];

beforeAll(async () => {
  srv = createServer((req, res) => {
    const path = (req.url ?? "").split("?")[0]!;
    if (dead && JSON.stringify(req.headers).includes(dead)) {
      res.writeHead(401, { "content-type": "application/json" });
      return void res.end(JSON.stringify({ error: "session expired" }));
    }
    seen.push(`${req.method} ${path}`);
    const [status, error] = answers[`${req.method} ${path}`] ?? [404, "not found"];
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(status < 400 ? {} : { error }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  capDir = mkdtempSync(join(tmpdir(), "cap-mcp-note-"));
});
afterAll(async () => {
  await new Promise<void>((r) => srv.close(() => r()));
  rmSync(capDir, { recursive: true, force: true });
});

async function start(phone = false, token = () => TOKEN) {
  const cap = createCapMcp({
    loadSession: () => ({ server: base, email: "a@b.test", token: token() }),
    capDir,
    log: (m) => logs.push(m),
    phone: phone ? { pollMs: 60_000, deviceName: "test-pc" } : false,
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([cap.server.connect(a), client.connect(b)]);
  const call = async (name: string) => {
    const r = (await client.callTool({ name, arguments: {} })) as { content: { text: string }[]; isError?: boolean };
    return { text: r.content.map((c) => c.text).join("\n"), isError: r.isError === true };
  };
  return { cap, call };
}

describe("status", () => {
  it("has version, started_at, stale and session", async () => {
    answers = { "GET /api/account": [200, ""] };
    const { cap, call } = await start();
    const s = JSON.parse((await call("status")).text);
    expect(s.version).toBe(JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
    expect(Date.parse(s.started_at)).toBeGreaterThan(0);
    expect(typeof s.stale).toBe("boolean");
    expect(s.session).toBe("ok");
    expect(JSON.stringify(s)).not.toContain(TOKEN);
    await cap.close();
  });
  it("says the session expired", async () => {
    answers = { "GET /api/account": [401, "session expired"] };
    const { cap, call } = await start();
    const s = JSON.parse((await call("status")).text);
    expect(s.session).toBe("expired");
    expect(s.hint).toContain("cap login");
    await cap.close();
  });
  it("unknown when the server cannot be asked", async () => {
    answers = { "GET /api/account": [503, "down"] };
    const { cap, call } = await start();
    expect(JSON.parse((await call("status")).text).session).toBe("unknown");
    await cap.close();
  });
});

describe("a new `cap login` while cap-mcp runs", () => {
  it("is picked up without a restart", async () => {
    answers = { "GET /api/account": [200, ""] };
    dead = TOKEN;
    let token = TOKEN;
    const { cap, call } = await start(false, () => token);
    try {
      expect(JSON.parse((await call("status")).text).session).toBe("expired");
      token = "stub-session-token-after-the-new-login-98765";
      expect(JSON.parse((await call("status")).text).session).toBe("ok");
      const r = await call("unlock");
      expect(r.isError).toBe(false);
      expect(JSON.parse(r.text).status).toBe("pending");
    } finally {
      dead = "";
      await cap.close();
    }
  });
});

describe("unlock", () => {
  it("with an expired session gives no page URL, only the cap login step", async () => {
    answers = { "GET /api/account": [401, "session expired"] };
    const { cap, call } = await start();
    const r = await call("unlock");
    expect(r.isError).toBe(true);
    expect(r.text).toContain("cap login");
    expect(r.text).not.toMatch(/127\.0\.0\.1:\d+\/c\//);
    await cap.close();
  });
  it("tells why the phone was not asked (401 on the approval request)", async () => {
    answers = { "GET /api/account": [200, ""], "POST /api/approvals": [401, "session expired"] };
    const { cap, call } = await start(true);
    const r = JSON.parse((await call("unlock")).text);
    expect(r.status).toBe("pending");
    expect(r.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/c\//);
    expect(r.phone_code).toBeUndefined();
    expect(r.phone_note).toContain("The phone was not asked");
    expect(r.phone_note).toContain("cap login");
    expect(JSON.stringify(r)).not.toContain(TOKEN);
    await cap.close();
  });
  it("a 403 on the approval request names the server's word", async () => {
    answers = { "GET /api/account": [200, ""], "POST /api/approvals": [403, "account disabled"] };
    const { cap, call } = await start(true);
    const r = JSON.parse((await call("unlock")).text);
    expect(r.phone_note).toContain("403 account disabled");
    expect(r.phone_note).not.toContain("Could not reach");
    await cap.close();
  });
});

describe("the password check on the page", () => {
  it("a 403 names the server's word, not 'Could not reach'", async () => {
    answers = { "POST /api/prelogin": [403, "read-only member"], "GET /api/account": [403, "read-only member"] };
    const v = new Vault({ server: base, email: "a@b.test", token: TOKEN }, Date.now, 60_000);
    const err = await v.tryUnlock("a password");
    expect(err).not.toContain("Could not reach");
    expect(err).toContain("403");
  });
  it("a request that never arrives says it could not reach the server", async () => {
    const v = new Vault({ server: "http://127.0.0.1:1", email: "a@b.test", token: TOKEN }, Date.now, 60_000);
    expect(await v.tryUnlock("a password")).toContain("Could not reach");
  });
});

it("nothing secret went to the log", () => {
  expect(logs.join("\n")).not.toContain(TOKEN);
});
