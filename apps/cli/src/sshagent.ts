// An SSH agent served from the vault (cap ssh agent).
// - speaks the agent protocol (draft-miller-ssh-agent): list identities (11 -> 12)
//   and sign (13 -> 14); everything else, including adding or removing keys, is
//   answered with failure (5): the keys come only from the vault
// - 監査 T-34: every signature is confirmed first (terminalConfirm: "Sign with <label>? [y/N/a]" on
//   the terminal that started the agent; no terminal = refused), and RSA signs only with SHA-2
//   (rsa-sha2-256/512): a request for ssh-rsa (SHA-1) gets failure
// - the private keys stay in this process's memory; nothing is written to disk
// - Windows: a named pipe with a random name (\\.\pipe\cap-ssh-agent-<32 hex>), elsewhere a unix socket that
//   only the owner can open (0600)
import { createPrivateKey, randomBytes, sign, type KeyObject } from "node:crypto";
import { chmodSync, rmSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { type SshPrivateKey, type SshPrivateParts, SshReader, sshMpint, sshString, sshU32 } from "@cap/core";

const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const big = (b: Uint8Array) => BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));
const unbig = (n: bigint) => {
  let h = n.toString(16);
  if (h.length % 2) h = "0" + h;
  return Buffer.from(h, "hex");
};
/** left-pad an unsigned integer to the curve's size (JWK wants a fixed length) */
const pad = (b: Uint8Array, n: number) => {
  const v = Buffer.from(b).subarray(Math.max(0, b.length - n));
  return Buffer.concat([Buffer.alloc(n - v.length), v]);
};

const CURVE: Record<string, { crv: string; size: number; hash: string }> = {
  nistp256: { crv: "P-256", size: 32, hash: "sha256" },
  nistp384: { crv: "P-384", size: 48, hash: "sha384" },
  nistp521: { crv: "P-521", size: 66, hash: "sha512" },
};

/** The key as a node KeyObject (from JWK, so no ASN.1 is written by hand). */
export function keyObjectOf(p: SshPrivateParts): KeyObject {
  if (p.type === "ssh-ed25519") return createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", d: b64u(p.seed), x: b64u(p.pub) }, format: "jwk" });
  if (p.type === "ssh-rsa") {
    const d = big(p.d);
    return createPrivateKey({
      key: {
        kty: "RSA",
        n: b64u(pad(p.n, p.n.length)),
        e: b64u(p.e),
        d: b64u(unbig(d)),
        p: b64u(p.p),
        q: b64u(p.q),
        dp: b64u(unbig(d % (big(p.p) - 1n))),
        dq: b64u(unbig(d % (big(p.q) - 1n))),
        qi: b64u(p.iqmp),
      },
      format: "jwk",
    });
  }
  const c = CURVE[p.curve];
  if (!c) throw new Error(`unsupported curve ${p.curve}`);
  // Q is 04 || x || y
  const x = p.q.subarray(1, 1 + c.size);
  const y = p.q.subarray(1 + c.size);
  return createPrivateKey({ key: { kty: "EC", crv: c.crv, x: b64u(x), y: b64u(y), d: b64u(pad(p.d, c.size)) }, format: "jwk" });
}

const SSH_AGENT_RSA_SHA2_256 = 2;
const SSH_AGENT_RSA_SHA2_512 = 4;

/** The signature blob the agent returns: string(name) || string(signature). Null: refused (an RSA request for SHA-1). */
export function signFor(key: SshPrivateKey, obj: KeyObject, data: Uint8Array, flags: number): Uint8Array | null {
  const p = key.parts;
  if (p.type === "ssh-ed25519") return Buffer.concat([sshString("ssh-ed25519"), sshString(sign(null, data, obj))]);
  if (p.type === "ssh-rsa") {
    // 監査 T-34: never SHA-1 (ssh-rsa); every OpenSSH since 7.2 asks for SHA-2 with these flags
    if (!(flags & (SSH_AGENT_RSA_SHA2_512 | SSH_AGENT_RSA_SHA2_256))) return null;
    const [name, hash] = flags & SSH_AGENT_RSA_SHA2_512 ? ["rsa-sha2-512", "sha512"] : ["rsa-sha2-256", "sha256"];
    return Buffer.concat([sshString(name), sshString(sign(hash, data, obj))]);
  }
  const c = CURVE[p.curve]!;
  const rs = sign(c.hash, data, { key: obj, dsaEncoding: "ieee-p1363" });
  const inner = Buffer.concat([sshMpint(rs.subarray(0, c.size)), sshMpint(rs.subarray(c.size))]);
  return Buffer.concat([sshString(p.type), sshString(inner)]);
}

export interface AgentKey {
  key: SshPrivateKey;
  /** shown by ssh-add -l: the key's comment, or the item's title */
  label: string;
}

const frame = (b: Uint8Array) => Buffer.concat([sshU32(b.length), b]);
const FAILURE = frame(new Uint8Array([5]));

/** Asked before every signature: true signs, false answers failure. */
export type Confirm = (label: string) => Promise<boolean>;

/** Answer one request message (without its length). Exported for tests. */
export async function answer(
  keys: { k: AgentKey; obj: KeyObject; blob: Buffer }[],
  msg: Uint8Array,
  onSign: (label: string) => void,
  confirm: Confirm,
): Promise<Buffer> {
  const type = msg[0];
  if (type === 11) {
    const parts: Uint8Array[] = [new Uint8Array([12]), sshU32(keys.length)];
    for (const k of keys) parts.push(sshString(k.blob), sshString(k.k.label));
    return frame(Buffer.concat(parts));
  }
  if (type === 13) {
    try {
      const r = new SshReader(msg.subarray(1));
      const blob = Buffer.from(r.bytes());
      const data = r.bytes();
      const flags = r.u32();
      const hit = keys.find((k) => k.blob.equals(blob));
      if (!hit) return FAILURE;
      // SHA-1 is refused before anyone is asked
      if (hit.k.key.parts.type === "ssh-rsa" && !(flags & (SSH_AGENT_RSA_SHA2_512 | SSH_AGENT_RSA_SHA2_256))) return FAILURE;
      if (!(await confirm(hit.k.label))) return FAILURE;
      const sig = signFor(hit.k.key, hit.obj, data, flags);
      if (!sig) return FAILURE;
      onSign(hit.k.label);
      return frame(Buffer.concat([new Uint8Array([14]), sshString(sig)]));
    } catch {
      return FAILURE;
    }
  }
  return FAILURE;
}

export interface ConfirmIo {
  /** the terminal the agent was started from */
  input: NodeJS.ReadableStream & { isTTY?: boolean };
  output: { write(s: string): unknown };
  timeoutMs?: number;
  /** how long an "a" answer lets the same key sign without asking */
  allowMs?: number;
  now?: () => number;
}

/**
 * The default Confirm: asks "Sign with <label>? [y/N/a]" on the terminal, one request at a time.
 * y signs once, a signs and lets that key sign without asking for 5 minutes, anything else (or no
 * answer in 30 s) refuses. Without a terminal every request is refused.
 */
export function terminalConfirm(io: ConfirmIo): Confirm {
  const timeoutMs = io.timeoutMs ?? 30_000;
  const allowMs = io.allowMs ?? 5 * 60_000;
  const now = io.now ?? Date.now;
  const allowed = new Map<string, number>();
  let queue: Promise<unknown> = Promise.resolve();
  const ask = (label: string) =>
    new Promise<boolean>((resolve) => {
      if ((allowed.get(label) ?? 0) > now()) return resolve(true);
      if (!io.input.isTTY) {
        io.output.write(`refused a signature with ${label}: no terminal to ask on\n`);
        return resolve(false);
      }
      io.output.write(`Sign with ${label}? [y/N/a] `);
      const done = (v: boolean, note = "") => {
        clearTimeout(timer);
        io.input.off("data", onData);
        io.input.pause();
        if (note) io.output.write(note);
        resolve(v);
      };
      const onData = (d: Buffer | string) => {
        const a = String(d).trim().toLowerCase();
        if (a === "a") allowed.set(label, now() + allowMs);
        done(a === "y" || a === "yes" || a === "a");
      };
      const timer = setTimeout(() => done(false, "\n(no answer: refused)\n"), timeoutMs);
      io.input.on("data", onData);
      io.input.resume();
    });
  return (label) => {
    const r = queue.then(() => ask(label));
    queue = r.catch(() => false);
    return r;
  };
}

/**
 * Where the agent listens. On Windows a named pipe whose name carries 32 random hex characters (監査 T-34):
 * a fixed name could be taken first by another process of any user (pipe squatting) or guessed and tried.
 */
export function defaultAgentPath(home: string, platform: NodeJS.Platform = process.platform): string {
  return platform === "win32" ? `\\\\.\\pipe\\cap-ssh-agent-${randomBytes(16).toString("hex")}` : `${home}/.cap/agent.sock`;
}

/** Serve the keys at `path` until the process ends. */
export function serveAgent(agentKeys: AgentKey[], path: string, onSign: (label: string) => void, confirm: Confirm): Promise<Server> {
  const keys = agentKeys.map((k) => ({ k, obj: keyObjectOf(k.key.parts), blob: Buffer.from(k.key.publicBlob) }));
  const server = createServer((sock: Socket) => {
    let buf = Buffer.alloc(0);
    // answers go out in the order the requests came (a signature waits for its confirmation)
    let chain: Promise<unknown> = Promise.resolve();
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4) {
        const n = buf.readUInt32BE(0);
        if (n > 256 * 1024) return sock.destroy(); // no request is this large
        if (buf.length < 4 + n) break;
        const msg = Buffer.from(buf.subarray(4, 4 + n));
        buf = buf.subarray(4 + n);
        chain = chain.then(async () => {
          const out = await answer(keys, msg, onSign, confirm);
          if (!sock.destroyed) sock.write(out);
        });
      }
    });
    sock.on("error", () => {});
  });
  if (process.platform !== "win32") rmSync(path, { force: true });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      if (process.platform !== "win32") chmodSync(path, 0o600);
      resolve(server);
    });
  });
}
