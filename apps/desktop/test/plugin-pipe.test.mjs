// #1672: the native plugin exe and the desktop app's pipe agree on the line protocol (both directions,
// non-ASCII names, cancel). Runs only on Windows after `node native/passkey-plugin/scripts/build.mjs`.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { passkeyBroker, pipeName, servePipe } from "../src/ospasskey.mjs";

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
