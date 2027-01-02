// SSH keys (v0.20): an item of kind "ssh" holds a private key in OpenSSH form
// (ssh_private_key, secret), its public key line (ssh_public_key) and the
// SHA-256 fingerprint ssh shows (ssh_fingerprint). Like every field they live
// in the encrypted item body; nothing here talks to the server.
//
// This module reads and writes the key formats only (browser and Node alike):
// - openssh-key-v1 private keys (ed25519, RSA, ECDSA P-256/384/521), unencrypted
//   — the vault is the encryption; a key with a passphrase is refused with a
//   message saying how to remove it
// - the public key line "ssh-ed25519 AAAA… comment" and its fingerprint
// - a new Ed25519 key with WebCrypto
// Signing (the agent) is in the command line, with node:crypto.
import { type Bytes, concat, fromUtf8, randomBytes, trimTrailing, utf8 } from "./encoding.ts";

export type SshKeyType = "ssh-ed25519" | "ssh-rsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521";

export const SSH_KEY_TYPES: readonly SshKeyType[] = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];

/** The private parts of a key, as the OpenSSH file holds them (big-endian unsigned integers, no sign byte). */
export type SshPrivateParts =
  | { type: "ssh-ed25519"; pub: Bytes; seed: Bytes }
  | { type: "ssh-rsa"; n: Bytes; e: Bytes; d: Bytes; iqmp: Bytes; p: Bytes; q: Bytes }
  | { type: "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521"; curve: string; q: Bytes; d: Bytes };

export interface SshPrivateKey {
  type: SshKeyType;
  /** the public key in wire form (what the agent lists and ssh compares) */
  publicBlob: Bytes;
  comment: string;
  parts: SshPrivateParts;
}

// ---------- base64 (standard alphabet, as ssh writes it) ----------
export function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(s: string): Bytes {
  const bin = atob(s.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out as Bytes;
}

// ---------- SSH wire format ----------
export class SshReader {
  private pos = 0;
  private readonly buf: Uint8Array;
  constructor(buf: Uint8Array) {
    this.buf = buf;
  }
  get done(): boolean {
    return this.pos >= this.buf.length;
  }
  get rest(): number {
    return this.buf.length - this.pos;
  }
  u32(): number {
    if (this.pos + 4 > this.buf.length) throw new Error("the key is cut short");
    const v = ((this.buf[this.pos]! << 24) >>> 0) + (this.buf[this.pos + 1]! << 16) + (this.buf[this.pos + 2]! << 8) + this.buf[this.pos + 3]!;
    this.pos += 4;
    return v;
  }
  byte(): number {
    if (this.pos >= this.buf.length) throw new Error("the key is cut short");
    return this.buf[this.pos++]!;
  }
  bytes(): Bytes {
    const n = this.u32();
    if (this.pos + n > this.buf.length) throw new Error("the key is cut short");
    const out = this.buf.slice(this.pos, this.pos + n) as Bytes;
    this.pos += n;
    return out;
  }
  str(): string {
    return fromUtf8(this.bytes());
  }
  /** an mpint without its sign byte */
  mpint(): Bytes {
    const b = this.bytes();
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    return b.slice(i) as Bytes;
  }
}

export const sshU32 = (n: number): Bytes => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]) as Bytes;
export const sshString = (b: Uint8Array | string): Bytes => {
  const v = typeof b === "string" ? utf8(b) : b;
  return concat(sshU32(v.length), v);
};
/** an unsigned big-endian integer as an SSH mpint (leading zeros dropped, a sign byte added when needed) */
export function sshMpint(b: Uint8Array): Bytes {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  const v = b.subarray(i);
  return sshString(v.length && v[0]! & 0x80 ? concat(new Uint8Array([0]), v) : v);
}

/** The wire form of a public key from its private parts. */
export function sshPublicBlobOf(p: SshPrivateParts): Bytes {
  switch (p.type) {
    case "ssh-ed25519":
      return concat(sshString(p.type), sshString(p.pub));
    case "ssh-rsa":
      return concat(sshString(p.type), sshMpint(p.e), sshMpint(p.n));
    default:
      return concat(sshString(p.type), sshString(p.curve), sshString(p.q));
  }
}

const CURVES: Record<string, SshKeyType> = { nistp256: "ecdsa-sha2-nistp256", nistp384: "ecdsa-sha2-nistp384", nistp521: "ecdsa-sha2-nistp521" };

// ---------- private key files ----------
const MAGIC = "openssh-key-v1\0";
const PEM_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_END = "-----END OPENSSH PRIVATE KEY-----";
/** The body between the first BEGIN line and the END line after it (plain searches: linear on any input). */
function pemBody(text: string): string | null {
  const b = text.indexOf(PEM_BEGIN);
  if (b < 0) return null;
  const e = text.indexOf(PEM_END, b + PEM_BEGIN.length);
  return e < 0 ? null : text.slice(b + PEM_BEGIN.length, e);
}

/** True when the text looks like a private key of any kind (OpenSSH or PEM). */
export const looksLikePrivateKey = (s: string): boolean => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(s);

/** Reads an OpenSSH private key file. Throws a sentence a person can act on. */
export function parseSshPrivateKey(text: string): SshPrivateKey {
  const body = pemBody(text);
  if (body === null) {
    if (/-----BEGIN (RSA|EC|DSA|ENCRYPTED)? ?PRIVATE KEY-----/.test(text)) {
      throw new Error('this key is in the older PEM form; convert it with "ssh-keygen -p -o -f <file>" (it rewrites the file in OpenSSH form)');
    }
    throw new Error("not an OpenSSH private key (it starts with -----BEGIN OPENSSH PRIVATE KEY-----)");
  }
  const raw = fromB64(body);
  if (fromUtf8(raw.subarray(0, MAGIC.length)) !== MAGIC) throw new Error("not an OpenSSH private key");
  const r = new SshReader(raw.subarray(MAGIC.length));
  const cipher = r.str();
  r.str(); // kdf name
  r.bytes(); // kdf options
  if (cipher !== "none") {
    throw new Error("this key has a passphrase; remove it from a copy with ssh-keygen -p -f <copy> (leave the new passphrase empty), then paste the copy (the vault keeps it encrypted)");
  }
  if (r.u32() !== 1) throw new Error("the file holds more than one key; store one key per item");
  const publicBlob = r.bytes();
  const s = new SshReader(r.bytes());
  if (s.u32() !== s.u32()) throw new Error("the key is damaged (its check numbers differ)");
  const type = s.str();
  let parts: SshPrivateParts;
  if (type === "ssh-ed25519") {
    const pub = s.bytes();
    const priv = s.bytes();
    if (pub.length !== 32 || priv.length !== 64) throw new Error("the Ed25519 key has the wrong length");
    parts = { type, pub, seed: priv.slice(0, 32) as Bytes };
  } else if (type === "ssh-rsa") {
    const n = s.mpint(), e = s.mpint(), d = s.mpint(), iqmp = s.mpint(), p = s.mpint(), q = s.mpint();
    parts = { type, n, e, d, iqmp, p, q };
  } else if (type.startsWith("ecdsa-sha2-")) {
    const curve = s.str();
    if (CURVES[curve] !== type) throw new Error(`unsupported curve ${curve}`);
    parts = { type: type as "ecdsa-sha2-nistp256", curve, q: s.bytes(), d: s.mpint() };
  } else {
    throw new Error(`${type} keys are not supported (Ed25519, RSA and ECDSA are)`);
  }
  const comment = s.str();
  return { type: parts.type, publicBlob, comment, parts };
}

/** Writes an unencrypted OpenSSH private key file (what ssh-keygen writes with an empty passphrase). */
export function formatSshPrivateKey(parts: SshPrivateParts, comment: string): string {
  let priv: Bytes;
  if (parts.type === "ssh-ed25519") priv = concat(sshString(parts.type), sshString(parts.pub), sshString(concat(parts.seed, parts.pub)));
  else if (parts.type === "ssh-rsa") {
    priv = concat(sshString(parts.type), sshMpint(parts.n), sshMpint(parts.e), sshMpint(parts.d), sshMpint(parts.iqmp), sshMpint(parts.p), sshMpint(parts.q));
  } else priv = concat(sshString(parts.type), sshString(parts.curve), sshString(parts.q), sshMpint(parts.d));
  const check = randomBytes(4);
  let section = concat(check, check, priv, sshString(comment));
  const pad: number[] = [];
  for (let i = 1; (section.length + pad.length) % 8 !== 0; i++) pad.push(i);
  section = concat(section, new Uint8Array(pad));
  const raw = concat(utf8(MAGIC), sshString("none"), sshString("none"), sshString(""), sshU32(1), sshString(sshPublicBlobOf(parts)), sshString(section));
  const b64 = toB64(raw).replace(/.{1,70}/g, "$&\n");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}-----END OPENSSH PRIVATE KEY-----\n`;
}

// ---------- public keys ----------
/** "ssh-ed25519 AAAA… comment" → its parts; throws on anything else. */
export function parseSshPublicKey(line: string): { type: string; blob: Bytes; comment: string } {
  // trim() + a base64 run that must end at a non-base64 character: the same parts as before without
  // the overlapping \s* / .*? quantifiers (ASVS V1.3.12, ReDoS).
  let m = /^(\S+)\s+([A-Za-z0-9+/=]+)(?![A-Za-z0-9+/=])([^]*)$/.exec(line.trim());
  if (m) {
    m[3] = m[3]!.trim();
    if (/[\n\r\u2028\u2029]/.test(m[3])) m = null; // the comment is one line, as before
  }
  if (!m) throw new Error('not an SSH public key (it looks like "ssh-ed25519 AAAA… comment")');
  let blob: Bytes;
  try {
    blob = fromB64(m[2]!);
  } catch {
    throw new Error("the public key is damaged");
  }
  const inner = new SshReader(blob).str();
  if (inner !== m[1]) throw new Error("the public key is damaged (its two type names differ)");
  return { type: m[1]!, blob, comment: m[3] ?? "" };
}

export const formatSshPublicKey = (blob: Uint8Array, comment: string): string => {
  const type = new SshReader(blob).str();
  return `${type} ${toB64(blob)}${comment ? ` ${comment}` : ""}`;
};

/** "SHA256:…" as ssh-keygen -l and GitHub show it. */
export async function sshFingerprint(blob: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", blob as Bytes));
  return `SHA256:${trimTrailing(toB64(h), "=")}`;
}

/** The public line and fingerprint of a private key file (to fill the item's other two fields). */
export async function describeSshPrivateKey(text: string): Promise<{ type: SshKeyType; publicKey: string; fingerprint: string; comment: string }> {
  const k = parseSshPrivateKey(text);
  return { type: k.type, publicKey: formatSshPublicKey(k.publicBlob, k.comment), fingerprint: await sshFingerprint(k.publicBlob), comment: k.comment };
}

/** A new Ed25519 key (WebCrypto). Returns the file, the public line and the fingerprint. */
export async function generateSshKey(comment: string): Promise<{ privateKey: string; publicKey: string; fingerprint: string }> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)) as Bytes;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const seed = pkcs8.slice(pkcs8.length - 32) as Bytes; // the PKCS#8 of Ed25519 ends with the 32-byte seed
  const parts: SshPrivateParts = { type: "ssh-ed25519", pub, seed };
  const blob = sshPublicBlobOf(parts);
  return { privateKey: formatSshPrivateKey(parts, comment), publicKey: formatSshPublicKey(blob, comment), fingerprint: await sshFingerprint(blob) };
}

/** True when WebCrypto here can make Ed25519 keys (older browsers cannot). */
export async function canGenerateSshKey(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign"]);
    return true;
  } catch {
    return false;
  }
}
