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
import { parseSshPrivateKey, sshString, sshU32 } from "@cap/core";
import { answer, keyObjectOf, serveAgent, type AgentKey } from "../src/sshagent.ts";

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
    server = await serveAgent(keys, sock, (l) => signed.push(l));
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
  it("answers failure to an unknown key, an unknown message and a broken request", () => {
    const d = mkdtempSync(join(tmpdir(), "cap-proto-"));
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", join(d, "p")]);
    const key = parseSshPrivateKey(readFileSync(join(d, "p"), "utf8"));
    rmSync(d, { recursive: true, force: true });
    const ks = [{ k: { key, label: "x" }, obj: keyObjectOf(key.parts), blob: Buffer.from(key.publicBlob) }];
    const fail = Buffer.from([0, 0, 0, 1, 5]);
    expect(answer(ks, new Uint8Array([17]), () => {})).toEqual(fail); // add identity
    expect(answer(ks, new Uint8Array([13, 0, 0]), () => {})).toEqual(fail);
    const other = Buffer.concat([new Uint8Array([13]), sshString(new Uint8Array(51)), sshString("data"), sshU32(0)]);
    expect(answer(ks, other, () => {})).toEqual(fail);
    const ok = Buffer.concat([new Uint8Array([13]), sshString(key.publicBlob), sshString("data"), sshU32(0)]);
    expect(answer(ks, ok, () => {})[4]).toBe(14);
  });
});
