// An SSH agent served from the vault (cap ssh agent).
// - speaks the agent protocol (draft-miller-ssh-agent): list identities (11 -> 12)
//   and sign (13 -> 14); everything else, including adding or removing keys, is
//   answered with failure (5): the keys come only from the vault
// - the private keys stay in this process's memory; nothing is written to disk
// - Windows: a named pipe (\\.\pipe\cap-ssh-agent), elsewhere a unix socket that
//   only the owner can open (0600)
import { createPrivateKey, sign, type KeyObject } from "node:crypto";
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

/** The signature blob the agent returns: string(name) || string(signature). */
export function signFor(key: SshPrivateKey, obj: KeyObject, data: Uint8Array, flags: number): Uint8Array {
  const p = key.parts;
  if (p.type === "ssh-ed25519") return Buffer.concat([sshString("ssh-ed25519"), sshString(sign(null, data, obj))]);
  if (p.type === "ssh-rsa") {
    const [name, hash] =
      flags & SSH_AGENT_RSA_SHA2_512 ? ["rsa-sha2-512", "sha512"] : flags & SSH_AGENT_RSA_SHA2_256 ? ["rsa-sha2-256", "sha256"] : ["ssh-rsa", "sha1"];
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

/** Answer one request message (without its length). Exported for tests. */
export function answer(keys: { k: AgentKey; obj: KeyObject; blob: Buffer }[], msg: Uint8Array, onSign: (label: string) => void): Buffer {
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
      const sig = signFor(hit.k.key, hit.obj, data, flags);
      onSign(hit.k.label);
      return frame(Buffer.concat([new Uint8Array([14]), sshString(sig)]));
    } catch {
      return FAILURE;
    }
  }
  return FAILURE;
}

export function defaultAgentPath(home: string): string {
  return process.platform === "win32" ? "\\\\.\\pipe\\cap-ssh-agent" : `${home}/.cap/agent.sock`;
}

/** Serve the keys at `path` until the process ends. */
export function serveAgent(agentKeys: AgentKey[], path: string, onSign: (label: string) => void): Promise<Server> {
  const keys = agentKeys.map((k) => ({ k, obj: keyObjectOf(k.key.parts), blob: Buffer.from(k.key.publicBlob) }));
  const server = createServer((sock: Socket) => {
    let buf = Buffer.alloc(0);
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 4) {
        const n = buf.readUInt32BE(0);
        if (n > 256 * 1024) return sock.destroy(); // no request is this large
        if (buf.length < 4 + n) break;
        const msg = buf.subarray(4, 4 + n);
        buf = buf.subarray(4 + n);
        sock.write(answer(keys, msg, onSign));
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
