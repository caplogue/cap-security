// #1672: the native plugin exe and the desktop app's pipe agree on the line protocol (both directions,
// non-ASCII names, cancel). Runs only on Windows after `node native/passkey-plugin/scripts/build.mjs`.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeCredential, parseRequest, passkeyBroker, pipeName, servePipe } from "../src/ospasskey.mjs";

const exe = fileURLToPath(new URL("../native/passkey-plugin/out/cap-passkey-plugin.exe", import.meta.url));
const ok = process.platform === "win32" && existsSync(exe);
const user = `captest${process.pid}`;
const b64u = (b) => Buffer.from(b).toString("base64url");
const run = (line) =>
  new Promise((res) => execFile(exe, ["pipe-test", line], { env: { ...process.env, USERNAME: user } }, (e, out) => res({ code: e?.code ?? 0, out })));
const kv = (out) => Object.fromEntries(out.trim().split(/\r?\n/).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

describe.skipIf(!ok)("desktop: plugin exe <-> pipe (#1672)", () => {
  it("relays a create and a get through the broker and reads the answers", async () => {
    let shown = 0;
    const b = passkeyBroker({ show: () => shown++ });
    const server = servePipe(b, { name: pipeName(user) });
    await new Promise((r) => server.once("listening", r));
    try {
      const hash = b64u(createHash("sha256").update("cdj").digest());
      const create = JSON.stringify({ v: 1, op: "create", rpId: "webauthn.io", rpName: "webauthn.io", userId: b64u("u1"), userName: "たろう", userDisplayName: "太郎", clientDataHash: hash, algs: [-7], exclude: [], caller: "msedge.exe" });
      const p = run(create);
      await new Promise((r) => setTimeout(r, 400));
      const r = b.handle({ op: "request" });
      expect(r.ok).toBe(true);
      expect(r.userName).toBe("たろう");
      expect(r.caller).toBe("msedge.exe");
      const made = b.handle({ op: "make" });
      b.handle({ op: "saved", credentialId: made.stored.credentialId });
      const a = kv((await p).out);
      expect(a.ok).toBe("true");
      expect(Buffer.from(a.authenticatorData, "base64url").length).toBeGreaterThan(37 + 16 + 2 + 32);
      expect(a.credentialId).toBe(made.stored.credentialId);

      const get = JSON.stringify({ v: 1, op: "get", rpId: "webauthn.io", clientDataHash: hash, allow: [made.stored.credentialId], caller: "msedge.exe" });
      const q = run(get);
      await new Promise((r) => setTimeout(r, 400));
      expect(b.handle({ op: "request" }).mode).toBe("get");
      expect(b.handle({ op: "use", passkey: JSON.stringify(made.stored) }).ok).toBe(true);
      const g = kv((await q).out);
      expect(g.ok).toBe("true");
      expect(g.userName).toBe("たろう");
      expect(g.userDisplayName).toBe("太郎");
      expect(g.signature.length).toBeGreaterThan(80);

      const c = run(create);
      await new Promise((r) => setTimeout(r, 400));
      b.handle({ op: "cancel" });
      const cc = kv((await c).out);
      expect(cc.ok).toBe("false");
      expect(cc.error).toBe("NotAllowedError");
      expect(shown).toBe(3);
    } finally {
      server.close();
    }
  }, 30000);

  it("says no answer when the app is not there", async () => {
    const r = await run(JSON.stringify({ v: 1, op: "get", rpId: "a.example", clientDataHash: "x" }));
    expect(r.code).toBe(2);
  }, 30000);
});

// #2531: Windows hands the plugin the foreground window (Chromium passes GetForegroundWindow), so with a terminal in front
// the log named WindowsTerminal.exe. The caller is now a process that has webauthn.dll loaded, never the window in front
// just because it is in front. Explorer (the taskbar, always there) does not ask for passkeys: handed its window, the
// plugin must not name it.
describe.skipIf(!ok)("desktop: plugin exe names the app that asked (#2531)", () => {
  it("does not name the foreground window's app when that app does not use WebAuthn", async () => {
    const out = await new Promise((res) => execFile(exe, ["caller", "explorer.exe"], (_e, o) => res(String(o).trim())));
    expect(out).toMatch(/^caller=/);
    expect(out).not.toMatch(/explorer\.exe$/i);
    // what it names, if anything, is another app (a browser when one is open)
    expect(out).toMatch(/^caller=(|[^\\/]+\.exe)$/i);
  }, 30000);
});

// #2450: Entra (login.microsoft.com) asks for a passkey with user verification required, direct attestation, credProtect
// and two algorithms (ES256, RS256). The plugin must read such a request the way Windows hands it over and the app must
// accept it (the 12/18 failure happened in Windows before the plugin was called; this pins our side). Synthetic values only.
const cbor = (v) => {
  const head = (t, n) => (n < 24 ? Buffer.from([(t << 5) | n]) : n < 256 ? Buffer.from([(t << 5) | 24, n]) : Buffer.from([(t << 5) | 25, n >> 8, n & 255]));
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === "string") { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (typeof v === "boolean") return Buffer.from([v ? 0xf5 : 0xf4]);
  if (Number.isInteger(v)) return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  return cbor(new Map(Object.entries(v)));
};
describe.skipIf(!ok)("desktop: plugin exe reads an Entra-shaped create (#2450)", () => {
  it("UV required, direct attestation, credProtect, ES256+RS256: decoded and accepted", async () => {
    const hash = createHash("sha256").update("entra-shaped").digest();
    const req = cbor(new Map([
      [1, hash],
      [2, { id: "login.microsoft.com", name: "Microsoft" }],
      [3, { id: Buffer.alloc(48, 7), name: "user@example.com", displayName: "Test User" }],
      [4, [{ alg: -7, type: "public-key" }, { alg: -257, type: "public-key" }]],
      [6, { credProtect: 1 }],
      [7, { rk: true, uv: true }],
    ]));
    const out = await new Promise((res) => execFile(exe, ["decode-make", req.toString("hex")], (_e, o) => res(String(o).trim())));
    const r = parseRequest(out);
    expect(r).toMatchObject({ op: "create", rpId: "login.microsoft.com", rpName: "Microsoft", userName: "user@example.com", algs: [-7, -257], clientDataHash: b64u(hash) });
    expect(r.userId).toBe(b64u(Buffer.alloc(48, 7)));
    const made = makeCredential(r);
    expect(made.stored.rpId).toBe("login.microsoft.com");
  }, 30000);
});
