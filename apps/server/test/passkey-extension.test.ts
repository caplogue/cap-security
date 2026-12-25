// #3396: the project's own browser extension may finish a passkey sign-in from its own page. The browser then
// writes the extension's origin (chrome-extension://<id>) into clientDataJSON.
// - POST /api/passkey/login accepts the vault's origin and the listed extension origins, nothing else (401)
// - registration keeps the vault's origin alone
// - the list is the project's id in the Chrome Web Store unless EXTENSION_ORIGINS says otherwise ("" = none)
// - the request of the sign-in carries no PRF output (the vault key is opened on the device)
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CapClient } from "@cap/core";
import { ConfigError, extensionOriginsOf, OWN_EXTENSION_ORIGINS } from "../src/config.ts";
import { SoftKey } from "./softkey.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const pw = "passkey extension test master password";
const OWN = "chrome-extension://mgipikagniedamdegmgdjlkiiffoikae";
const OTHER = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";

/** A soft key that says the user was verified, and whose "browser" writes the origin given (null: the vault's). */
function passkey() {
  const k = new SoftKey() as unknown as {
    authData: (rp: string, flags: number, attested: boolean) => Uint8Array;
    client: (type: string, challenge: string, rpId: string) => Uint8Array;
  };
  const plain = k.authData.bind(k);
  k.authData = (rp, flags, attested) => plain(rp, flags | 0x04, attested);
  const state = { origin: null as string | null };
  k.client = (type, challenge, rpId) => new Uint8Array(Buffer.from(JSON.stringify({ type, challenge, origin: state.origin ?? `https://${rpId}`, crossOrigin: false })));
  return { key: k as unknown as SoftKey, from: (o: string | null) => void (state.origin = o) };
}

function suite(vars: Record<string, string> = {}) {
  const w = inProcess(vars);
  const post = async (path: string, body: Json, token?: string) => {
    const r = await w.call(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
    return { status: r.status, body: (await r.json()) as Json };
  };
  const account = async (tag: string) => {
    const email = `pkx-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const c = new CapClient(ORIGIN);
    await c.register(email, pw);
    await c.login(email, pw);
    const p = passkey();
    const ch = await c.passkeyRegistrationOptions(email, pw);
    await c.addPasskey(ch.challenge_id, p.key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    return { c, email, ...p };
  };
  /** One passkey sign-in whose clientDataJSON names `origin` (null: the vault's own). */
  const signIn = async (o: { email: string; key: SoftKey; from: (x: string | null) => void }, origin: string | null) => {
    const opt = (await post("/api/passkey/login/options", { email: o.email })).body;
    o.from(origin);
    const credential = o.key.get(opt.options as Json);
    o.from(null);
    return post("/api/passkey/login", { challenge_id: opt.challenge_id, credential });
  };
  return { w, post, account, signIn };
}

describe("a passkey sign-in from the extension's own page (#3396)", () => {
  const s = suite();
  beforeAll(() => s.w.install());
  afterAll(() => s.w.restore());

  it("EXTENSION_ORIGINS: unset = the project's extension, empty = none, anything that is not an extension origin is refused", () => {
    expect(OWN_EXTENSION_ORIGINS).toEqual([OWN]);
    expect(extensionOriginsOf(undefined)).toEqual([OWN]);
    expect(extensionOriginsOf("")).toEqual([]);
    expect(extensionOriginsOf(` ${OTHER}, ${OWN}\n${OTHER}`)).toEqual([OTHER, OWN]);
    for (const bad of ["*", "chrome-extension://*", `${OWN}/`, "https://evil.example", "moz-extension://120743af-1421-42f0-8b26-e0dce75caac5", "chrome-extension://short", `${OWN}x`, OWN.toUpperCase()])
      expect(() => extensionOriginsOf(bad), bad).toThrow(ConfigError);
    expect(() => extensionOriginsOf(Array.from({ length: 9 }, (_, i) => `chrome-extension://${String.fromCharCode(97 + i).repeat(32)}`).join(","))).toThrow(ConfigError);
  });

  it("the vault's origin and the project's extension sign in; any other origin is 401", async () => {
    const o = await s.account("own");
    const web = await s.signIn(o, null);
    expect(web.status).toBe(200);
    const ext = await s.signIn(o, OWN);
    expect(ext.status).toBe(200);
    expect(typeof ext.body.token).toBe("string");
    expect(ext.body.account_id).toBe(web.body.account_id);
    expect(typeof ext.body.wrapped_vk).toBe("string");
    // another extension, a site, a look-alike of the id, the id with a path, Firefox's kind of origin
    for (const origin of [OTHER, "https://evil.example", `${OWN}x`, `${OWN}/`, `${OWN}.evil.example`, OWN.replace("chrome-extension", "https"), "moz-extension://120743af-1421-42f0-8b26-e0dce75caac5", "null", ""]) {
      const r = await s.signIn(o, origin);
      expect(r.status, origin).toBe(401);
      expect(r.body, origin).toEqual({ error: "invalid credentials" });
    }
    // and the refusals are counted like any failed sign-in
    const fails = s.w.store.rows<{ n: number }>("SELECT COUNT(*) AS n FROM audit WHERE kind = 'login_passkey_fail'")[0]!;
    expect(fails.n).toBe(9);
  });

  it("the sign-in's request carries no PRF output, and the options name the vault as the relying party", async () => {
    const o = await s.account("prf");
    const c = new CapClient(ORIGIN);
    const ch = await c.passkeyLoginOptions(o.email);
    expect((ch.options as Json).rpId).toBe(new URL(ORIGIN).hostname);
    o.from(OWN);
    const credential = o.key.get(ch.options as Json);
    o.from(null);
    // what a browser adds for PRF: the client must not pass it on
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const marker = Buffer.from(prf).toString("base64url");
    await c.loginWithPasskey(ch.challenge_id, { ...credential, clientExtensionResults: {} }, prf).catch(() => {}); // the test's PRF opens no vault key: only the request matters here
    const sent = s.w.last(s.w.sent, "/api/passkey/login");
    expect(Object.keys(sent).sort()).toEqual(["challenge_id", "credential", "include", "session_key"].filter((k) => k in sent).sort());
    expect(JSON.stringify(sent)).not.toContain(marker);
    expect(JSON.stringify(sent)).not.toMatch(/prf/i);
    expect(sent.credential.clientExtensionResults).toEqual({});
  });

  it("registration keeps the vault's origin alone: the extension's origin adds no passkey", async () => {
    const o = await s.account("reg");
    const p = passkey();
    const ch = await o.c.passkeyRegistrationOptions(o.email, pw);
    p.from(OWN);
    const made = p.key.create(ch.options as Json);
    await expect(o.c.addPasskey(ch.challenge_id, made, crypto.getRandomValues(new Uint8Array(32)))).rejects.toThrow();
    expect((await o.c.listPasskeys()).passkeys).toHaveLength(1);
  });
});

describe("EXTENSION_ORIGINS on the server (#3396)", () => {
  const none = suite({ EXTENSION_ORIGINS: "" });
  const other = suite({ EXTENSION_ORIGINS: OTHER });

  it('"" turns it off: only the vault\'s origin signs in', async () => {
    none.w.install();
    try {
      const o = await none.account("none");
      expect((await none.signIn(o, null)).status).toBe(200);
      expect((await none.signIn(o, OWN)).status).toBe(401);
    } finally {
      none.w.restore();
    }
  });

  it("a server may list another id (a self-built copy): that one signs in, the store's does not", async () => {
    other.w.install();
    try {
      const o = await other.account("other");
      expect((await other.signIn(o, OTHER)).status).toBe(200);
      expect((await other.signIn(o, OWN)).status).toBe(401);
    } finally {
      other.w.restore();
    }
  });
});
