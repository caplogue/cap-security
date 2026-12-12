// The vault's SSH agent against the real OpenSSH tools: ssh-add lists the keys,
// and ssh-keygen -Y sign gets signatures from the agent that ssh-keygen -Y
// check-novalidate accepts, for every key type (RSA with SHA-2 too).
import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import type { Server } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EventEmitter } from "node:events";
import { generateKeyPairSync, verify } from "node:crypto";
import { generateSshKey, parseSshPrivateKey, type SshPrivateKey, SshReader, sshMpint, sshString, sshU32 } from "@cap/core";
import { answer, defaultAgentPath, keyObjectOf, serveAgent, terminalConfirm, type AgentKey } from "../src/sshagent.ts";

const run = promisify(execFile);
// On Windows the agent is a named pipe, which only the Windows OpenSSH can open
// (Git Bash's MSYS ssh-add cannot).
const WIN = "C:/Windows/System32/OpenSSH/";
const tool = (name: string) => (process.platform === "win32" ? `${WIN}${name}.exe` : name);
const dir = mkdtempSync(join(tmpdir(), "cap-agent-"));
let tools = true;
try {
  execFileSync(tool("ssh-add"), ["-h"], { stdio: "ignore" });
} catch (e) {
  tools = (e as { code?: string }).code !== "ENOENT";
}

const TYPES: [string, string[]][] = [
  ["ed25519", []],
  ["rsa", ["-b", "2048"]],
  ["ecdsa", ["-b", "256"]],
  ["ecdsa", ["-b", "384"]],
  ["ecdsa", ["-b", "521"]],
];
const files: { f: string; label: string }[] = [];
const keys: AgentKey[] = [];
const sock = process.platform === "win32" ? `\\\\.\\pipe\\cap-ssh-agent-test-${process.pid}` : join(dir, "agent.sock");
let server: Server | undefined;
const signed: string[] = [];

describe.skipIf(!tools)("cap ssh agent with OpenSSH", () => {
  beforeAll(async () => {
    for (const [t, extra] of TYPES) {
      const f = join(dir, `${t}${extra.join("")}`);
      const label = `cap test ${t} ${extra.join(" ")}`.trim();
      execFileSync("ssh-keygen", ["-q", "-t", t, ...extra, "-N", "", "-C", label, "-f", f]);
      files.push({ f, label });
      keys.push({ key: parseSshPrivateKey(readFileSync(f, "utf8")), label });
      rmSync(f); // only the public half stays on disk: signing must go through the agent
    }
    server = await serveAgent(keys, sock, (l) => signed.push(l), async () => true);
  });
  afterAll(() => {
    server?.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const env = () => ({ ...process.env, SSH_AUTH_SOCK: sock });

  it("ssh-add -l lists every key with its fingerprint", async () => {
    const { stdout } = await run(tool("ssh-add"), ["-l", "-E", "sha256"], { env: env() });
    for (const { f, label } of files) {
      const fp = execFileSync("ssh-keygen", ["-l", "-E", "sha256", "-f", `${f}.pub`], { encoding: "utf8" }).split(" ")[1]!;
      expect(stdout).toContain(fp);
      expect(stdout).toContain(label);
    }
  });

  it("ssh-keygen -Y sign gets valid signatures from the agent for every key type", async () => {
    const msg = join(dir, "message.txt");
    writeFileSync(msg, "a commit to sign\n");
    for (const { f, label } of files) {
      rmSync(`${msg}.sig`, { force: true });
      // -f names the public key: the private half must come from the agent
      await run(tool("ssh-keygen"), ["-Y", "sign", "-n", "git", "-f", `${f}.pub`, msg], { env: env() });
      const sig = readFileSync(`${msg}.sig`);
      const r = await new Promise<number>((resolve) => {
        const p = execFile("ssh-keygen", ["-Y", "check-novalidate", "-n", "git", "-s", `${msg}.sig`], (e) => resolve(e ? 1 : 0));
        p.stdin!.end(readFileSync(msg));
      });
      expect(r, label).toBe(0);
      expect(sig.length).toBeGreaterThan(100);
    }
    expect(signed).toEqual(files.map((x) => x.label));
  });

  it("adding or removing keys through the agent is refused (keys come only from the vault)", async () => {
    await expect(run(tool("ssh-add"), ["-D"], { env: env() })).rejects.toBeTruthy();
    const { stdout } = await run(tool("ssh-add"), ["-l"], { env: env() });
    expect(stdout.trim().split("\n")).toHaveLength(files.length);
  });
});

// needs ssh-keygen to make a key file, like the OpenSSH tests above
describe.skipIf(!tools)("agent protocol", () => {
  it("answers failure to an unknown key, an unknown message and a broken request", async () => {
    const d = mkdtempSync(join(tmpdir(), "cap-proto-"));
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", join(d, "p")]);
    const key = parseSshPrivateKey(readFileSync(join(d, "p"), "utf8"));
    rmSync(d, { recursive: true, force: true });
    const ks = [{ k: { key, label: "x" }, obj: keyObjectOf(key.parts), blob: Buffer.from(key.publicBlob) }];
    const fail = Buffer.from([0, 0, 0, 1, 5]);
    const yes = async () => true;
    expect(await answer(ks, new Uint8Array([17]), () => {}, yes)).toEqual(fail); // add identity
    expect(await answer(ks, new Uint8Array([13, 0, 0]), () => {}, yes)).toEqual(fail);
    const other = Buffer.concat([new Uint8Array([13]), sshString(new Uint8Array(51)), sshString("data"), sshU32(0)]);
    expect(await answer(ks, other, () => {}, yes)).toEqual(fail);
    const ok = Buffer.concat([new Uint8Array([13]), sshString(key.publicBlob), sshString("data"), sshU32(0)]);
    expect((await answer(ks, ok, () => {}, yes))[4]).toBe(14);
  });
});

// 監査 T-34 — keys made without ssh-keygen, so these run everywhere
const b = (v: string) => Buffer.from(v, "base64url");
function rsaKey(): SshPrivateKey {
  const j = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" });
  const parts = { type: "ssh-rsa" as const, n: b(j.n!), e: b(j.e!), d: b(j.d!), iqmp: b(j.qi!), p: b(j.p!), q: b(j.q!) };
  const publicBlob = Buffer.concat([sshString("ssh-rsa"), sshMpint(parts.e), sshMpint(parts.n)]);
  return { type: "ssh-rsa", publicBlob, comment: "rsa", parts } as unknown as SshPrivateKey;
}
const entry = (key: SshPrivateKey, label: string) => ({ k: { key, label }, obj: keyObjectOf(key.parts), blob: Buffer.from(key.publicBlob) });
const signReq = (key: SshPrivateKey, flags: number) => Buffer.concat([new Uint8Array([13]), sshString(key.publicBlob), sshString("data to sign"), sshU32(flags)]);
const FAIL = Buffer.from([0, 0, 0, 1, 5]);

describe("agent: confirm every signature, no SHA-1 (監査 T-34)", () => {
  it("a refused confirmation answers FAILURE (5) and signs nothing", async () => {
    const key = parseSshPrivateKey((await generateSshKey("t34")).privateKey);
    const asked: string[] = [];
    const signedNow: string[] = [];
    const r = await answer([entry(key, "ed")], signReq(key, 0), (l) => signedNow.push(l), async (l) => (asked.push(l), false));
    expect(r).toEqual(FAIL);
    expect(asked).toEqual(["ed"]);
    expect(signedNow).toEqual([]);
  });

  it("ssh-rsa with flags 0 (SHA-1) is refused without asking; flags 2 / 4 sign rsa-sha2-256 / 512 after the confirmation", async () => {
    const key = rsaKey();
    const asked: string[] = [];
    const yes = async (l: string) => (asked.push(l), true);
    expect(await answer([entry(key, "rsa")], signReq(key, 0), () => {}, yes)).toEqual(FAIL);
    expect(asked).toEqual([]);
    for (const [flags, name, hash] of [[2, "rsa-sha2-256", "sha256"], [4, "rsa-sha2-512", "sha512"]] as const) {
      const r = await answer([entry(key, "rsa")], signReq(key, flags), () => {}, yes);
      expect(r[4]).toBe(14);
      const sig = new SshReader(new SshReader(r.subarray(5)).bytes());
      expect(new TextDecoder().decode(sig.bytes())).toBe(name);
      expect(verify(hash, Buffer.from("data to sign"), entry(key, "x").obj, sig.bytes())).toBe(true);
    }
    expect(asked).toEqual(["rsa", "rsa"]);
  });

  class FakeTty extends EventEmitter {
    isTTY = true;
    pause() {
      return this;
    }
    resume() {
      return this;
    }
  }

  it("the terminal question: y signs, N refuses, a lets the same key sign for 5 minutes without asking", async () => {
    const input = new FakeTty();
    const out: string[] = [];
    let t = 1_000_000;
    const confirm = terminalConfirm({ input: input as never, output: { write: (s: string) => out.push(s) }, now: () => t });
    const answerWith = async (label: string, reply: string) => {
      const p = confirm(label);
      await new Promise((r) => setImmediate(r));
      input.emit("data", reply + "\n");
      return p;
    };
    expect(await answerWith("k1", "y")).toBe(true);
    expect(await answerWith("k1", "")).toBe(false);
    expect(await answerWith("k1", "a")).toBe(true);
    const n = out.length;
    t += 4 * 60_000;
    expect(await confirm("k1")).toBe(true); // within 5 minutes: not asked
    expect(out.length).toBe(n);
    expect(await answerWith("k2", "n")).toBe(false); // another key is still asked
    t += 2 * 60_000;
    expect(await answerWith("k1", "y")).toBe(true); // after 5 minutes: asked again
    expect(out.filter((s) => s.startsWith("Sign with")).length).toBe(5);
  });

  it("no answer in time refuses; without a terminal every signature is refused", async () => {
    const input = new FakeTty();
    const slow = terminalConfirm({ input: input as never, output: { write: () => {} }, timeoutMs: 20 });
    expect(await slow("k")).toBe(false);
    const noTty = Object.assign(new FakeTty(), { isTTY: false });
    const out: string[] = [];
    const none = terminalConfirm({ input: noTty as never, output: { write: (s: string) => out.push(s) } });
    expect(await none("k")).toBe(false);
    expect(out.join("")).toMatch(/no terminal/);
  });

  it("asks one request at a time", async () => {
    const input = new FakeTty();
    const out: string[] = [];
    const confirm = terminalConfirm({ input: input as never, output: { write: (s: string) => out.push(s) } });
    const a = confirm("first");
    const b2 = confirm("second");
    await new Promise((r) => setImmediate(r));
    expect(out).toEqual(["Sign with first? [y/N/a] "]);
    input.emit("data", "y\n");
    expect(await a).toBe(true);
    await new Promise((r) => setImmediate(r));
    expect(out[1]).toBe("Sign with second? [y/N/a] ");
    input.emit("data", "n\n");
    expect(await b2).toBe(false);
  });
});

describe("default agent path (監査 T-34)", () => {
  it("Windows: a pipe name with 32 random hex characters, new each start", () => {
    const a = defaultAgentPath("C:/Users/x", "win32");
    const b = defaultAgentPath("C:/Users/x", "win32");
    expect(a).toMatch(/^\\\\\.\\pipe\\cap-ssh-agent-[0-9a-f]{32}$/);
    expect(a).not.toBe(b);
  });
  it("elsewhere: the socket under ~/.cap", () => {
    expect(defaultAgentPath("/home/x", "linux")).toBe("/home/x/.cap/agent.sock");
  });
});
