// #2697: unlock and fill approved on the owner's phone, against the real Worker (wrangler dev + local D1).
// The "phone" is a second CapClient signed in to the same account and unlocked there with the master password;
// the computer's MCP never gets the password. Forged answers (no vault key) are refused.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { CapClient, DEFAULT_KDF, type ItemBody, newId, randomBytes, sealUnlockAnswer } from "@cap/core";
import { type CapMcp, createCapMcp } from "../src/server.ts";
import type { Session } from "../src/vault.ts";

const baseUrl = inject("baseUrl");
const email = `phone-${Date.now()}@example.test`;
const master = "a long master password for the phone approval test";
const GH_PW = "gh-Phone-Approval-Password-7q";
const gh = newId();

let session: Session;
let capDir: string;
let phone: CapClient;
let phoneToken: string;
const sent: string[] = [];
const logs: string[] = [];

beforeAll(async () => {
  const pc = new CapClient(baseUrl);
  await pc.register(email, master);
  await pc.login(email, master);
  await pc.putItem(gh, 0, { title: "GitHub", username: "octo", url: "https://github.com", password: GH_PW } satisfies ItemBody);
  session = { server: baseUrl, email, token: pc.token! };
  pc.lock();
  phone = new CapClient(baseUrl);
  // everything the phone sends, to show the master password never leaves it in an approval
  const f = phone.fetch;
  phone.fetch = (input, init) => {
    if (String(input).includes("/api/approvals")) sent.push(String(init?.body ?? ""));
    return f(input, init);
  };
  await phone.login(email, master);
  phoneToken = phone.token!;
  capDir = mkdtempSync(join(tmpdir(), "cap-phone-test-"));
});
afterAll(() => rmSync(capDir, { recursive: true, force: true }));

async function start(): Promise<{ cap: CapMcp; call: (n: string, a?: Record<string, unknown>) => Promise<{ text: string; isError: boolean }>; clip: string[] }> {
  const clip: string[] = [];
  const cap = createCapMcp({
    loadSession: () => session,
    capDir,
    clipboard: { write: async (t) => void clip.push(t) },
    clipboardClearMs: 60_000,
    log: (m) => void logs.push(m),
    phone: { pollMs: 50, deviceName: "test-pc" },
  });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0" });
  await Promise.all([cap.server.connect(a), client.connect(b)]);
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const r = (await client.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean };
    return { text: r.content.map((c) => c.text).join("\n"), isError: r.isError === true };
  };
  return { cap, call, clip };
}

/** Calls the tool until its answer is no longer "pending" (the phone's answer is read every 50 ms). */
async function until(call: () => Promise<{ text: string; isError: boolean }>) {
  for (let i = 0; i < 100; i++) {
    const r = await call();
    if (!r.text.includes('"pending"')) return r;
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error("still pending");
}

const raw = (path: string, body: unknown) =>
  fetch(`${baseUrl}${path}`, { method: "POST", headers: { authorization: `Bearer ${phoneToken}`, "content-type": "application/json" }, body: JSON.stringify(body) });

describe("phone approval", () => {
  let env: Awaited<ReturnType<typeof start>>;
  beforeAll(async () => {
    env = await start();
  });
  afterAll(() => env.cap.close());

  it("unlock: the phone sees the request with the same code, approves, and the computer is unlocked", async () => {
    const r = await env.call("unlock");
    const p = JSON.parse(r.text) as { status: string; url: string; phone_code: string; phone: string };
    expect(p.status).toBe("pending");
    expect(p.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/c\//);
    expect(p.phone_code).toMatch(/^\d{3} \d{3}$/);
    const list = await phone.pendingApprovals();
    expect(list).toHaveLength(1);
    expect(list[0]!.request.detail).toMatchObject({ kind: "unlock", device: "test-pc", email });
    expect(list[0]!.code).toBe(p.phone_code);
    await phone.answerApproval(list[0]!, true);
    expect((await until(() => env.call("unlock"))).text).toBe("unlocked");
    const s = await env.call("search", { query: "GitHub" });
    expect(s.text).toContain(gh);
    // what went from the phone holds neither the master password nor anything the server could open
    expect(sent.join("\n")).not.toContain(master);
    expect(sent.some((b) => b.includes('"sealed"'))).toBe(true);
    // #3638: a new computer and a new phone use cap-approval-v2 (the X-Wing ciphertext went through the server)
    expect(sent.some((b) => b.includes('"v":2') && b.includes('"ct"'))).toBe(true);
  });

  it("fill: approved on the phone, the password goes to the clipboard and not to the assistant", async () => {
    const r = await env.call("fill", { id: gh });
    expect(JSON.parse(r.text).phone_code).toMatch(/^\d{3} \d{3}$/);
    const list = await phone.pendingApprovals();
    expect(list[0]!.request.detail).toMatchObject({ kind: "fill", title: "GitHub", field: "password" });
    await phone.answerApproval(list[0]!, true);
    const done = await until(() => env.call("fill", { id: gh }));
    expect(done.isError).toBe(false);
    expect(done.text).not.toContain(GH_PW);
    expect(env.clip).toContain(GH_PW);
  });

  it("fill: an approval made without the vault key (a server or a stolen session) is refused", async () => {
    const before = env.clip.length;
    await env.call("fill", { id: gh });
    const [a] = await phone.pendingApprovals();
    const res = await raw(`/api/approvals/${a!.id}/answer`, { answer: { approve: true, tag: Buffer.from(randomBytes(32)).toString("base64url") } });
    expect(res.status).toBe(200);
    const r = await until(() => env.call("fill", { id: gh }));
    expect(r.isError).toBe(true);
    expect(env.clip.length).toBe(before);
    expect(logs.some((l) => l.includes("did not match this vault's key"))).toBe(true);
  });

  it("unlock: denied on the phone, or answered with a vault key that is not the account's, stays locked", async () => {
    await env.call("lock");
    await env.call("unlock");
    let [a] = await phone.pendingApprovals();
    await phone.answerApproval(a!, false);
    const r = await until(() => env.call("unlock"));
    expect(r.isError).toBe(true);
    expect(r.text).toContain("did not unlock");

    await env.call("unlock");
    [a] = await phone.pendingApprovals();
    const forged = await sealUnlockAnswer(a!.id, a!.request, { account_id: phone.accountId!, vk: randomBytes(32), kdf: DEFAULT_KDF });
    expect((await raw(`/api/approvals/${a!.id}/answer`, { answer: forged })).status).toBe(200);
    expect((await until(() => env.call("unlock"))).isError).toBe(true);
    expect(JSON.parse((await env.call("status")).text).unlocked).toBe(false);
  });

  it("an answer is handed out once and only to the asking session", async () => {
    await env.call("unlock");
    const [a] = await phone.pendingApprovals();
    // the phone's session cannot read the computer's request state
    const peek = await fetch(`${baseUrl}/api/approvals/${a!.id}`, { headers: { authorization: `Bearer ${phoneToken}` } });
    expect(await peek.json()).toEqual({ status: "expired" });
    await phone.answerApproval(a!, true);
    expect((await until(() => env.call("unlock"))).text).toBe("unlocked");
    expect((await raw(`/api/approvals/${a!.id}/answer`, { answer: { approve: false } })).status).toBe(404);
    expect(await phone.pendingApprovals()).toHaveLength(0);
  });
});
