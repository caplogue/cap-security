// #1672: the Windows passkey provider signs exactly as the vault's own passkeys (packages/core/src/passkey.ts),
// only from the clientDataHash Windows hands over instead of the challenge.
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createPasskey, getAssertion as coreGet } from "../../../packages/core/src/passkey.ts";
import { AAGUID, coseKey, getAssertion, makeCredential, parseRequest, passkeyBroker, pipeName } from "../src/ospasskey.mjs";

const sha = (b) => createHash("sha256").update(b).digest();
const b64u = (b) => Buffer.from(b).toString("base64url");
// a fixed P-256 key (RFC 6979 A.2.5's key), so the bytes are known
const D = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const X = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const Y = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
const jwk = { kty: "EC", crv: "P-256", d: b64u(Buffer.from(D, "hex")), x: b64u(Buffer.from(X, "hex")), y: b64u(Buffer.from(Y, "hex")) };
const keyPair = { privateKey: createPrivateKey({ key: jwk, format: "jwk" }), publicKey: createPublicKey({ key: jwk, format: "jwk" }) };
const fixed = (n) => Buffer.alloc(n, 0xab);
const req = (o = {}) => ({ op: "create", rpId: "webauthn.io", rpName: "webauthn.io", userId: b64u(Buffer.from("user-1")), userName: "alice", userDisplayName: "Alice", clientDataHash: b64u(sha("cdj")), algs: [-7, -257], allow: [], exclude: [], ...o });

describe("desktop: Windows passkey provider (#1672)", () => {
  it("builds the create authenticatorData byte for byte (known key, known credential id)", () => {
    const m = makeCredential(req(), { rand: fixed, keyPair, now: 1 });
    const expected = Buffer.concat([
      sha(Buffer.from("webauthn.io")),
      Buffer.of(0x5d), // UP UV BE BS AT
      Buffer.alloc(4),
      AAGUID,
      Buffer.of(0, 32),
      Buffer.alloc(32, 0xab),
      Buffer.from("a5010203262001215820" + X + "225820" + Y, "hex"),
    ]);
    expect(m.authenticatorData.toString("hex")).toBe(expected.toString("hex"));
    expect(coseKey(Buffer.from(X, "hex"), Buffer.from(Y, "hex")).toString("hex")).toBe("a5010203262001215820" + X.toLowerCase() + "225820" + Y.toLowerCase());
    expect(m.stored).toMatchObject({ credentialId: b64u(Buffer.alloc(32, 0xab)), rpId: "webauthn.io", userHandle: b64u(Buffer.from("user-1")), userName: "alice", alg: -7, created_at: 1 });
  });

  it("signs authenticatorData ∥ clientDataHash, and the vault's passkey from core works the same", async () => {
    const m = makeCredential(req(), { rand: fixed, keyPair });
    const g = req({ op: "get", allow: [m.stored.credentialId] });
    const a = getAssertion(m.stored, g);
    expect(a.authenticatorData.toString("hex")).toBe(sha(Buffer.from("webauthn.io")).toString("hex") + "1d00000000");
    expect(verify("sha256", Buffer.concat([a.authenticatorData, sha("cdj")]), keyPair.publicKey, a.signature)).toBe(true);
    expect(a.userHandle.toString()).toBe("user-1");

    // a passkey made by the extension / web vault (core) signs here, and core's authenticatorData is the same
    const made = await createPasskey({ rpId: "example.com", origin: "https://example.com", challenge: b64u(Buffer.from("c")), userHandle: b64u(Buffer.from("u")), userName: "bob", userDisplayName: "Bob", algs: [-7] });
    const core = await coreGet(made.stored, { origin: "https://example.com", rpId: "example.com", challenge: b64u(Buffer.from("c")) });
    const cdh = sha(Buffer.from(core.response.clientDataJSON, "base64url"));
    const mine = getAssertion(made.stored, { rpId: "example.com", clientDataHash: b64u(cdh), allow: [] });
    expect(b64u(mine.authenticatorData)).toBe(core.response.authenticatorData);
    const pub = createPublicKey({ key: Buffer.from(made.response.response.publicKey, "base64url"), format: "der", type: "spki" });
    expect(verify("sha256", Buffer.concat([mine.authenticatorData, cdh]), pub, mine.signature)).toBe(true);
    // and a passkey made here signs in core (the vault keeps one form)
    const c2 = await coreGet(m.stored, { origin: "https://webauthn.io", rpId: "webauthn.io", challenge: "Yw" });
    const ad = Buffer.from(c2.response.authenticatorData, "base64url");
    expect(verify("sha256", Buffer.concat([ad, sha(Buffer.from(c2.response.clientDataJSON, "base64url"))]), keyPair.publicKey, Buffer.from(c2.response.signature, "base64url"))).toBe(true);
  });

  it("refuses another site's passkey, an unlisted one, a bad hash and a site without ES256", () => {
    const m = makeCredential(req(), { rand: fixed, keyPair });
    expect(() => getAssertion(m.stored, req({ op: "get", rpId: "evil.example" }))).toThrow(/another site/);
    expect(() => getAssertion(m.stored, req({ op: "get", allow: ["other"] }))).toThrow(/did not list/);
    expect(() => getAssertion(m.stored, req({ op: "get", clientDataHash: "AAAA" }))).toThrow(/clientDataHash/);
    expect(() => makeCredential(req({ algs: [-257] }))).toThrow(/ES256/);
  });

  it("reads only well-formed requests from the pipe", () => {
    const line = (o) => JSON.stringify({ v: 1, ...req(), ...o });
    expect(parseRequest(line({ rpId: "WebAuthn.io" })).rpId).toBe("webauthn.io");
    for (const rpId of ["https://webauthn.io", "a b", "", "x/y", "a..b"]) expect(() => parseRequest(line({ rpId }))).toThrow();
    expect(() => parseRequest(JSON.stringify({ v: 2, ...req() }))).toThrow();
    expect(() => parseRequest(line({ op: "delete" }))).toThrow();
    expect(parseRequest(line({ caller: "msedge.exe<script>" })).caller).toBe("msedge.exescript");
    expect(pipeName("ky ota")).toBe("\\\\.\\pipe\\cap-security-passkey-ky_ota");
  });

  it("#2468: an autofill get still waiting does not block the explicit get; a late hang-up of the old one leaves the new one", () => {
    const logs = [];
    let shown = 0;
    const b = passkeyBroker({ show: () => shown++, log: (...a) => logs.push(a.join(" ")) });
    const auto = [];
    const explicit = [];
    const autoReply = (a) => auto.push(a);
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), autoReply); // the page's conditional get
    const old = b.handle({ id: "a", op: "request" });
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), (a) => explicit.push(a)); // the Authenticate button
    expect(auto).toEqual([{ ok: false, error: "NotAllowedError", why: "superseded" }]);
    expect(explicit.length).toBe(0);
    expect(shown).toBe(2); // the window comes up again for the new request
    b.cancelled(autoReply); // Windows hangs up the old one late
    expect(explicit.length).toBe(0);
    const cur = b.handle({ id: "b", op: "request" });
    expect(cur.ok).toBe(true);
    expect(cur.rid).not.toBe(old.rid);
    // a screen still showing the old request cannot answer the new one
    expect(b.handle({ op: "cancel", rid: old.rid }).ok).toBe(false);
    expect(explicit.length).toBe(0);
    const made = makeCredential({ rpId: "webauthn.io", clientDataHash: sha("x").toString("base64url"), userId: "dXNlcg", userName: "alice" }, { rand: fixed, keyPair });
    expect(b.handle({ op: "use", passkey: JSON.stringify(made.stored), rid: cur.rid }).ok).toBe(true);
    expect(explicit[0]).toMatchObject({ ok: true, credentialId: made.stored.credentialId });
    expect(logs).toContain("passkey answer get NotAllowedError superseded");
  });

  it("release: the waiting request is given back so the vault can use its own key, and the page is told once to say so", () => {
    const b = passkeyBroker({ show: () => {} });
    const answers = [];
    expect(b.handle({ id: "0", op: "release" })).toEqual({ id: "0", ok: true, released: false });
    b.request(JSON.stringify({ v: 1, ...req({ op: "get", caller: "chrome.exe" }) }), (a) => answers.push(a));
    expect(b.handle({ id: "1", op: "release" })).toEqual({ id: "1", ok: true, released: true });
    expect(answers).toEqual([{ ok: false, error: "NotAllowedError", why: "given back for the vault's own key" }]);
    expect(b.pending).toBe(null);
    expect(b.handle({ id: "2", op: "request" })).toEqual({ id: "2", ok: false, again: true, rpId: "webauthn.io", caller: "chrome.exe" });
    expect(b.handle({ id: "3", op: "request" })).toEqual({ id: "3", ok: false });
    // the browser asks again before the page looked: the new request is shown, not the note
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), (a) => answers.push(a));
    b.handle({ op: "release" });
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), (a) => answers.push(a));
    expect(b.handle({ id: "4", op: "request" }).ok).toBe(true);
  });

  it("the broker logs why a request ended (page cancel, timeout, Windows hang-up)", async () => {
    const logs = [];
    const b = passkeyBroker({ show: () => {}, log: (...a) => logs.push(a.join(" ")), timeoutMs: 5 });
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), () => {});
    b.handle({ op: "cancel", error: "SecurityError" });
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), () => {});
    b.cancelled();
    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), () => {});
    await new Promise((r) => setTimeout(r, 30));
    expect(logs.filter((l) => l.startsWith("passkey answer"))).toEqual([
      "passkey answer get NotAllowedError page SecurityError",
      "passkey answer get NotAllowedError cancelled",
      "passkey answer get NotAllowedError timeout",
    ]);
  });

  it("the broker: create → make → saved answers Windows; get → use answers; cancel refuses", () => {
    let shown = 0;
    const b = passkeyBroker({ show: () => shown++, makeOpts: { rand: fixed, keyPair } });
    const answers = [];
    b.request(JSON.stringify({ v: 1, ...req() }), (a) => answers.push(a));
    expect(shown).toBe(1);
    b.request(JSON.stringify({ v: 1, ...req() }), (a) => answers.push(a)); // a second while the first waits: the newest wins
    expect(answers.shift()).toMatchObject({ ok: false, error: "NotAllowedError", why: "superseded" });
    expect(shown).toBe(2);
    const r = b.handle({ id: "1", op: "request" });
    expect(r).toMatchObject({ id: "1", ok: true, mode: "create", origin: "https://webauthn.io", rpId: "webauthn.io", app: "" });
    expect(b.handle({ id: "2", op: "use", passkey: "{}" }).ok).toBe(false); // not for a create
    const made = b.handle({ id: "3", op: "make" });
    expect(made.ok).toBe(true);
    expect(b.handle({ id: "4", op: "saved", credentialId: "wrong" }).ok).toBe(false);
    expect(answers.length).toBe(0);
    expect(b.handle({ id: "5", op: "saved", credentialId: made.stored.credentialId }).ok).toBe(true);
    expect(answers.shift()).toMatchObject({ ok: true, credentialId: made.stored.credentialId });

    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), (a) => answers.push(a));
    expect(b.handle({ op: "use", passkey: JSON.stringify(made.stored) }).ok).toBe(true);
    const got = answers.shift();
    expect(got).toMatchObject({ ok: true, credentialId: made.stored.credentialId, userName: "alice" });
    expect(verify("sha256", Buffer.concat([Buffer.from(got.authenticatorData, "base64url"), sha("cdj")]), keyPair.publicKey, Buffer.from(got.signature, "base64url"))).toBe(true);

    b.request(JSON.stringify({ v: 1, ...req({ op: "get" }) }), (a) => answers.push(a));
    b.handle({ op: "cancel" });
    expect(answers.shift()).toMatchObject({ ok: false, error: "NotAllowedError" });
    b.request(JSON.stringify({ v: 1, ...req() }), (a) => answers.push(a));
    b.handle({ op: "cancel", error: "InvalidStateError" });
    expect(answers.shift()).toMatchObject({ ok: false, error: "InvalidStateError" });
    b.request(JSON.stringify({ v: 1, ...req() }), (a) => answers.push(a));
    b.cancelled(); // Windows hung up
    expect(answers.shift()).toMatchObject({ ok: false, why: "cancelled" });
    expect(b.handle({ op: "request" }).ok).toBe(false);
  });
});

describe("desktop: ensurePlugin (#1672)", async () => {
  const { ensurePlugin } = await import("../src/ospasskey.mjs");
  const { mkdtempSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const dir = mkdtempSync(join(tmpdir(), "cappk-"));
  writeFileSync(join(dir, "cap-passkey-plugin.exe"), "");
  writeFileSync(join(dir, "cap-passkey.msix"), "");
  const fake = (answers) => {
    const calls = [];
    return { calls, run: async (_exe, args) => (calls.push(args.join(" ")), answers.shift() ?? { code: 0, out: "" }) };
  };
  it("installs the identity package and registers when nothing is there", async () => {
    const f = fake([{ code: 3, out: "absent 0x80090011" }, { code: 0, out: "installed" }, { code: 3, out: "absent 0x80070002" }, { code: 0, out: "registered" }, { code: 4, out: "disabled" }]);
    expect(await ensurePlugin({ dir, appExe: "C:/app/CAP SECURITY.exe", run: f.run })).toBe("disabled");
    expect(f.calls[1]).toMatch(/^install file:\/\/\/.*cap-passkey\.msix file:\/\/\//);
    expect(f.calls[3]).toBe("register C:/app/CAP SECURITY.exe");
  });
  it("does nothing more when it is already enabled, stops when the package is refused", async () => {
    const f = fake([{ code: 0, out: "enabled" }]);
    expect(await ensurePlugin({ dir, appExe: "x", run: f.run })).toBe("enabled");
    expect(f.calls).toEqual(["state"]);
    const g = fake([{ code: 3, out: "absent 0x80090011" }, { code: 2, out: "install failed 0x800b0109" }]);
    expect(await ensurePlugin({ dir, appExe: "x", run: g.run })).toMatch(/install failed/);
    expect(g.calls.length).toBe(2);
  });
  it("is quiet when the files are not shipped", async () => {
    expect(await ensurePlugin({ dir: join(dir, "none"), appExe: "x", run: async () => ({}) })).toBe("");
  });
});

describe("desktop: the provider at start (#5782)", async () => {
  const { pluginPlan, startProvider, ensurePlugin, STORE_SKIP } = await import("../src/ospasskey.mjs");
  const { mkdtempSync, writeFileSync, readFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const spy = () => {
    const lines = [];
    return { lines, log: (...a) => lines.push(a.map(String).join(" ")) };
  };
  const settle = () => new Promise((r) => setTimeout(r, 20));

  it("plans by where the app runs", () => {
    expect(pluginPlan({ platform: "win32", packaged: true, windowsStore: false, test: false })).toBe("prepare");
    expect(pluginPlan({ platform: "win32", packaged: true, windowsStore: true, test: false })).toBe("store");
    expect(pluginPlan({ platform: "win32", packaged: false, windowsStore: false, test: false })).toBe("pipe");
    expect(pluginPlan({ platform: "win32", packaged: true, windowsStore: false, test: true })).toBe("none");
    expect(pluginPlan({ platform: "linux", packaged: true, windowsStore: false, test: false })).toBe("none");
    expect(pluginPlan({ platform: "darwin", packaged: true, windowsStore: true, test: false })).toBe("none");
  });

  it("Store package: no pipe, no exe run, one state line in the log", async () => {
    const s = spy();
    let served = 0;
    let ran = 0;
    const r = startProvider({ plan: "store", broker: {}, dir: "x", appExe: "x", run: async () => (ran++, { code: 0, out: "enabled" }), log: s.log, serve: () => (served++, {}) });
    await settle();
    expect(r).toBe(null);
    expect([served, ran]).toEqual([0, 0]);
    expect(s.lines).toEqual([`passkey plugin state ${STORE_SKIP}`]);
  });

  it("installed app: the state, install and register steps each leave a line in the given log", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cappk-"));
    writeFileSync(join(dir, "cap-passkey-plugin.exe"), "");
    writeFileSync(join(dir, "cap-passkey.msix"), "");
    const answers = [{ code: 3, out: "absent 0x80090011\r\n" }, { code: 0, out: "installed" }, { code: 3, out: "absent 0x80070002" }, { code: 0, out: "registered" }, { code: 0, out: "enabled" }];
    const s = spy();
    const server = {};
    const r = startProvider({ plan: "prepare", broker: {}, dir, appExe: "C:/app/CAP SECURITY.exe", run: async () => answers.shift(), log: s.log, serve: (_b, o) => (o.log("passkey pipe on", "p"), server) });
    for (let i = 0; i < 50 && s.lines.length < 6; i++) await settle();
    expect(r).toBe(server);
    expect(s.lines).toEqual([
      "passkey pipe on p",
      "passkey plugin state absent 0x80090011 3",
      "passkey plugin install installed 0",
      "passkey plugin state absent 0x80070002 3",
      "passkey plugin register registered 0",
      "passkey plugin state enabled 0",
    ]);
    // the arguments (paths with the user's name) are not in the log
    expect(s.lines.join("\n")).not.toMatch(/file:|CAP SECURITY\.exe/);
  });

  it("a run from the source tree: the pipe only; a failing step is logged, not thrown", async () => {
    const s = spy();
    let ensured = 0;
    startProvider({ plan: "pipe", broker: {}, dir: "x", appExe: "x", run: async () => ({}), log: s.log, serve: () => ({}), ensure: async () => ensured++ });
    expect(ensured).toBe(0);
    startProvider({ plan: "prepare", broker: {}, dir: "x", appExe: "x", run: async () => ({}), log: s.log, serve: () => ({}), ensure: async () => Promise.reject(new Error("spawn EPERM")) });
    await settle();
    expect(s.lines).toEqual(["passkey plugin spawn EPERM"]);
    expect(startProvider({ plan: "none", broker: {}, log: s.log, serve: () => ({}) })).toBe(null);
  });

  it("says so when the files are not shipped, and keeps a long answer to one short line", async () => {
    const s = spy();
    expect(await ensurePlugin({ dir: join(tmpdir(), "cappk-none"), appExe: "x", run: async () => ({}), log: s.log })).toBe("");
    expect(s.lines).toEqual(["passkey plugin state not shipped"]);
    const dir = mkdtempSync(join(tmpdir(), "cappk-"));
    writeFileSync(join(dir, "cap-passkey-plugin.exe"), "");
    const t = spy();
    await ensurePlugin({ dir, appExe: "x", run: async () => ({ code: 0, out: "enabled\nmore\n" + "x".repeat(500) }), log: t.log });
    expect(t.lines.length).toBe(1);
    expect(t.lines[0].length).toBeLessThan(240);
    expect(t.lines[0]).not.toMatch(/\n/);
  });

  it("main.mjs gives the provider the log that writes passkey.log, and tells the page about the Store package", () => {
    const here = import.meta.dirname;
    const main = readFileSync(join(here, "..", "src", "main.mjs"), "utf8");
    expect(main).toMatch(/startProvider\(\{[^}]*log: passkeyLog \}\)/);
    expect(main).toMatch(/windowsStore: !!process\.windowsStore, test: TEST \}\)/);
    expect(main).not.toMatch(/servePipe|ensurePlugin\(/);
    expect(main).toMatch(/additionalArguments: process\.windowsStore \? \["--cap-store"\] : \[\]/);
    expect(readFileSync(join(here, "..", "src", "preload.cjs"), "utf8")).toMatch(/store: process\.argv\.includes\("--cap-store"\)/);
  });
});
