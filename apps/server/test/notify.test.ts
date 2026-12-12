// Audit T-06: a new way into the account mails its owner, once per operation.
// Against the server with mail (relayUrl: Email Sending through the fake /relay API):
// - passkey added, MCP token made, authenticator app turned on, new backup codes,
//   authenticator app turned off: one mail each
// - sign-in from a new device (address + User-Agent) mails; the same device again does not,
//   and the very first device of a new account is only recorded
// - a failed send (the fake refuses "bounce-" addresses) does not fail the operation and
//   leaves notice_fail in the audit log
import { createHash, createHmac, generateKeyPairSync, type KeyObject } from "node:crypto";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { CapClient, toB64url } from "@cap/core";

const relayUrl = inject("relayUrl");
const fakeCfUrl = inject("fakeCfUrl");
const pw = "account notice test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

// Every request of this file comes from `device.ip` with `device.ua`, so the test picks the device.
const device = { ip: "10.60.0.1", ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36" };
let nextIp = 1;
const freshIp = () => `10.61.${Math.floor(nextIp / 250)}.${(nextIp++ % 250) + 1}`;
const realFetch = globalThis.fetch;
globalThis.fetch = (input: RequestInfo | URL, init: RequestInit = {}) => {
  const headers = new Headers(init.headers);
  if (!headers.has("cf-connecting-ip")) headers.set("cf-connecting-ip", device.ip);
  headers.set("user-agent", device.ua);
  return realFetch(input, { ...init, headers });
};

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("relayPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

interface Mail {
  to: string;
  subject: string;
  text: string;
}
async function mailsTo(to: string): Promise<Mail[]> {
  const calls = (await (await realFetch(`${fakeCfUrl}/__calls`)).json()) as { path: string; body: Mail }[];
  return calls.filter((x) => x.path === "/relay/plain" && x.body?.to === to).map((x) => x.body);
}
/** Waits for the count to settle (the mail is sent before the response, so this is quick). */
async function countAfter(to: string, before: number, want: number): Promise<Mail[]> {
  for (let i = 0; i < 20; i++) {
    const m = await mailsTo(to);
    if (m.length >= before + want) return m.slice(before);
    await new Promise((r) => setTimeout(r, 100));
  }
  return (await mailsTo(to)).slice(before);
}

async function account(prefix = "notify") {
  device.ip = freshIp();
  const email = `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(relayUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

// ---------- a software passkey (as in passkeys-reauth.test.ts; the origin is the server's PUBLIC_ORIGIN) ----------
function head(major: number, n: number): number[] {
  if (n < 24) return [(major << 5) | n];
  if (n < 256) return [(major << 5) | 24, n];
  return [(major << 5) | 25, n >> 8, n & 255];
}
function cbor(v: unknown): number[] {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = [...Buffer.from(v)];
    return [...head(3, b.length), ...b];
  }
  if (v instanceof Uint8Array) return [...head(2, v.length), ...v];
  const entries = v instanceof Map ? [...v.entries()] : Object.entries(v as object);
  return [...head(5, entries.length), ...entries.flatMap(([k, x]) => [...cbor(k), ...cbor(x)])];
}
const sha = (b: Uint8Array | string) => new Uint8Array(createHash("sha256").update(b).digest());
function softPasskey(options: Json): Json {
  const id = crypto.getRandomValues(new Uint8Array(16));
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" }) as { publicKey: KeyObject };
  const pub = publicKey.export({ format: "jwk" }) as Json;
  const rpId = options.rp.id as string;
  const cose = new Map<number, unknown>([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, new Uint8Array(Buffer.from(pub.x, "base64url"))],
    [-3, new Uint8Array(Buffer.from(pub.y, "base64url"))],
  ]);
  const authData = new Uint8Array([...sha(rpId), 0x45, 0, 0, 0, 1, ...new Uint8Array(16), 0, id.length, ...id, ...cbor(cose)]);
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: options.challenge, origin: new URL(relayUrl).origin, crossOrigin: false }));
  const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
  return {
    id: toB64url(id),
    rawId: toB64url(id),
    type: "public-key",
    response: { clientDataJSON: toB64url(clientData), attestationObject: toB64url(new Uint8Array(att)), transports: ["usb"] },
    clientExtensionResults: {},
  };
}

// ---------- the authenticator app's code (RFC 6238) ----------
function b32dec(s: string): Buffer {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const out: number[] = [];
  let bits = 0,
    val = 0;
  for (const ch of s) {
    val = (val << 5) | abc.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function code(secret: string, step: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}
const nowStep = () => Math.floor(Date.now() / 1000 / 30);

describe("account notices (audit T-06)", () => {
  it("a passkey added mails the owner once", async () => {
    const { c, email } = await account();
    const before = (await mailsTo(email)).length;
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, softPasskey(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    const m = await countAfter(email, before, 1);
    expect(m).toHaveLength(1);
    expect(m[0]!.subject).toContain("passkey was added");
    expect(m[0]!.text).toContain("パスキーが追加されました");
    expect(m[0]!.text).toContain(device.ip);
    expect(m[0]!.text).toContain("Chrome on Windows");
    expect(m[0]!.text).toContain(new URL(relayUrl).origin + "/");
  });

  it("a remote MCP token made mails the owner once", async () => {
    const { c, email } = await account();
    const before = (await mailsTo(email)).length;
    await c.createMcpToken("agent", email, pw);
    const m = await countAfter(email, before, 1);
    expect(m.map((x) => x.subject)).toEqual([expect.stringContaining("MCP token")]);
  });

  it("the second step changed (app on, new backup codes, app off) mails once each", async () => {
    const { c, email } = await account();
    const before = (await mailsTo(email)).length;
    const setup = await c.setupTotp(email, pw);
    await c.enableTotp(code(setup.secret, nowStep()));
    expect((await countAfter(email, before, 1)).map((x) => x.subject)).toEqual([expect.stringContaining("authenticator app was turned on")]);
    await c.newBackupCodes(email, pw);
    expect((await countAfter(email, before, 2)).map((x) => x.subject)[1]).toContain("backup codes");
    await c.removeTotp(email, pw);
    const m = await countAfter(email, before, 3);
    expect(m).toHaveLength(3);
    expect(m[2]!.subject).toContain("turned off");
  });

  it("a sign-in from a new device mails; the same device again does not; the first device of an account does not", async () => {
    const { email } = await account();
    // the sign-up device's own sign-in (in account()) mailed nothing
    expect(await mailsTo(email)).toEqual([]);
    const home = device.ip;
    // same address and browser again: nothing
    await new CapClient(relayUrl).login(email, pw);
    await new Promise((r) => setTimeout(r, 300));
    expect(await mailsTo(email)).toEqual([]);
    // another address: one mail naming it
    device.ip = freshIp();
    await new CapClient(relayUrl).login(email, pw);
    const m = await countAfter(email, 0, 1);
    expect(m).toHaveLength(1);
    expect(m[0]!.subject).toContain("new device");
    expect(m[0]!.text).toContain(device.ip);
    // that device again, a second time: no more mail
    await new CapClient(relayUrl).login(email, pw);
    // the same address with another browser is another device
    device.ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";
    await new CapClient(relayUrl).login(email, pw);
    const m2 = await countAfter(email, 0, 2);
    expect(m2).toHaveLength(2);
    expect(m2[1]!.text).toContain("Safari on iOS");
    // back home: known (its session is still there)
    device.ip = home;
    device.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
    await new CapClient(relayUrl).login(email, pw);
    await new Promise((r) => setTimeout(r, 300));
    expect(await mailsTo(email)).toHaveLength(2);
  });

  it("a reset with the recovery code mails the owner once, at the moment of the reset (#1694)", async () => {
    device.ip = freshIp();
    const email = `notify-rec-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const c = new CapClient(relayUrl);
    const { recoveryCode } = await c.register(email, pw);
    await c.login(email, pw); // the first device: recorded, no mail
    const before = (await mailsTo(email)).length;
    await new CapClient(relayUrl).recover(email, recoveryCode, `${pw} after the recovery`);
    const got = await countAfter(email, before, 1);
    expect(got).toHaveLength(1);
    expect(got[0]!.subject).toMatch(/reset with your recovery code/);
    expect(got[0]!.text).toContain("回復コードでマスターパスワードが作り直されました");
    // only once: nothing more arrives for the same reset
    await new Promise((r) => setTimeout(r, 500));
    expect((await mailsTo(email)).length).toBe(before + 1);
  });

  it("a failed send does not stop the operation and is audited as notice_fail", async () => {
    const { c, email } = await account("bounce-notify");
    await c.createMcpToken("agent", email, pw);
    expect((await c.listMcpTokens()).tokens).toHaveLength(1);
    device.ip = freshIp();
    await new CapClient(relayUrl).login(email, pw); // a new device: the notice fails, the sign-in does not
    const kinds = sql<{ kind: string }>(`SELECT kind FROM audit WHERE account_id = (SELECT id FROM account WHERE email = '${email}') ORDER BY id`).map((r) => r.kind);
    expect(kinds).toContain("mcp_token_create");
    expect(kinds.filter((k) => k === "notice_fail")).toHaveLength(2);
    expect(kinds.at(-1)).toBe("notice_fail");
  });
});

describe("account notices without mail", () => {
  it("a server with no mail set up sends nothing and the operations work as before", async () => {
    const baseUrl = inject("baseUrl"); // no ALIAS_SENDER relay, no MAIL_API_KEY
    device.ip = freshIp();
    const email = `nomail-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const c = new CapClient(baseUrl);
    await c.register(email, pw);
    await c.login(email, pw);
    await c.createMcpToken("agent", email, pw);
    device.ip = freshIp();
    await new CapClient(baseUrl).login(email, pw); // a new device
    expect((await c.listMcpTokens()).tokens).toHaveLength(1);
    expect(await mailsTo(email)).toEqual([]);
    const out = execFileSync(
      process.execPath,
      [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command",
        `SELECT kind FROM audit WHERE account_id = (SELECT id FROM account WHERE email = '${email}')`],
      { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
    );
    const kinds = (JSON.parse(out) as { results: { kind: string }[] }[])[0]!.results.map((r) => r.kind);
    expect(kinds).toContain("mcp_token_create");
    expect(kinds).not.toContain("notice_fail");
  });
});
