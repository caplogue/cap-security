// Phone approval for the local MCP (#2697, docs/PHONE_APPROVAL.md).
//
// The computer running cap-mcp asks; the owner's phone (the web vault or the app, already unlocked there with
// the master password) answers. The master password never leaves the phone. The server only relays:
//
// - The computer signs each request with a device identity key (ECDSA P-256, kept in ~/.cap) and puts a fresh
//   ECDH P-256 public key in it. The phone checks the signature and pins the identity key the first time,
//   after the owner compared a 6-digit code shown on both sides (a server that swaps keys changes the code).
// - unlock: the phone seals {account id, vault key, KDF params} to the request's ECDH key (ECDH → HKDF →
//   AES-256-GCM, bound to the request id and its signed content). The server sees ciphertext only.
// - fill: the computer is already unlocked; the phone answers with an HMAC under a key derived from the vault
//   key. The server cannot make one, so it cannot approve a copy by itself.
import { hkdf, unwrap, wrap } from "./crypto.ts";
import { concat, fromB64url, fromUtf8, toB64url, toHex, utf8, type Bytes } from "./encoding.ts";
import { type KdfParams, isKdfParams } from "./params.ts";

const subtle = () => globalThis.crypto.subtle;
const V = "cap-approval-v1";
const P256 = { name: "ECDSA", namedCurve: "P-256" } as const;
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

export type ApprovalKind = "unlock" | "fill";
export const APPROVAL_FIELDS = ["password", "username", "notes", "totp"] as const;

/** What the owner sees on the phone. Never a secret value. */
export interface ApprovalDetail {
  kind: ApprovalKind;
  /** the computer's name (hostname), as the owner would recognise it */
  device: string;
  email: string;
  item_id?: string;
  title?: string;
  field?: string;
}

/** The request as the computer signs it (sent to POST /api/approvals). */
export interface ApprovalRequest {
  v: 1;
  detail: ApprovalDetail;
  /** ECDH P-256 public key for this request only (raw, base64url) */
  pc_pub: string;
  /** the computer's identity key (ECDSA P-256 raw public key, base64url) */
  id_pub: string;
  nonce: string;
  /** ECDSA P-256 / SHA-256 over signedBytes() */
  sig: string;
}

/** The phone's answer. */
export type ApprovalAnswer =
  | { approve: false }
  | { approve: true; phone_pub: string; sealed: string }
  | { approve: true; tag: string };

/** What an unlock answer opens to on the computer. */
export interface ApprovalKeys {
  account_id: string;
  vk: Bytes;
  kdf: KdfParams;
}

const MAX = { device: 64, email: 254, item_id: 160, title: 200, field: 16 };
const clean = (s: unknown, n: number): string | undefined =>
  typeof s === "string" ? s.replace(/[\p{Cc}\p{Cf}]/gu, "").slice(0, n) : undefined;

/** Keeps only the known fields, trimmed (both sides sign and check this form). */
export function normalDetail(d: ApprovalDetail): ApprovalDetail {
  if (d.kind !== "unlock" && d.kind !== "fill") throw new Error("unknown approval kind");
  const out: ApprovalDetail = { kind: d.kind, device: clean(d.device, MAX.device) ?? "", email: clean(d.email, MAX.email) ?? "" };
  if (d.kind === "fill") {
    if (!(APPROVAL_FIELDS as readonly string[]).includes(d.field ?? "")) throw new Error("unknown field");
    out.item_id = clean(d.item_id, MAX.item_id) ?? "";
    out.title = clean(d.title, MAX.title) ?? "";
    out.field = d.field!;
  }
  return out;
}

/** The bytes the identity key signs: fixed key order, so both sides make the same string. */
function signedBytes(r: Omit<ApprovalRequest, "sig">): Bytes {
  const d = normalDetail(r.detail);
  const detail = [d.kind, d.device, d.email, d.item_id ?? "", d.title ?? "", d.field ?? ""];
  return utf8(JSON.stringify([V, r.v, detail, r.pc_pub, r.id_pub, r.nonce]));
}

/** What an answer is bound to: the server's request id and the signed request. */
async function transcript(id: string, r: ApprovalRequest): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", concat(signedBytes(r), fromB64url(r.sig))));
  return `${V}|${id}|${toHex(h)}`;
}

/** A device identity key pair, exportable so cap-mcp can keep it in ~/.cap (0600). */
export async function newDeviceIdentity(): Promise<{ privateJwk: JsonWebKey; publicJwk: JsonWebKey }> {
  const kp = (await subtle().generateKey(P256, true, ["sign", "verify"])) as CryptoKeyPair;
  return { privateJwk: await subtle().exportKey("jwk", kp.privateKey), publicJwk: await subtle().exportKey("jwk", kp.publicKey) };
}

/** The computer: a signed request plus the ECDH private key that opens the answer (kept in memory only). */
export async function newApprovalRequest(
  identity: { privateJwk: JsonWebKey; publicJwk: JsonWebKey },
  detail: ApprovalDetail,
): Promise<{ request: ApprovalRequest; ecdh: CryptoKey }> {
  const signKey = await subtle().importKey("jwk", identity.privateJwk, P256, false, ["sign"]);
  const idPub = await subtle().importKey("jwk", identity.publicJwk, P256, true, ["verify"]);
  const eph = (await subtle().generateKey(ECDH, false, ["deriveBits"])) as CryptoKeyPair;
  const unsigned = {
    v: 1 as const,
    detail: normalDetail(detail),
    pc_pub: toB64url(new Uint8Array(await subtle().exportKey("raw", eph.publicKey))),
    id_pub: toB64url(new Uint8Array(await subtle().exportKey("raw", idPub))),
    nonce: toB64url(globalThis.crypto.getRandomValues(new Uint8Array(16))),
  };
  const sig = new Uint8Array(await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, signKey, signedBytes(unsigned)));
  return { request: { ...unsigned, sig: toB64url(sig) }, ecdh: eph.privateKey };
}

/** The phone: true when the request is well formed and signed by its id_pub. */
export async function verifyApprovalRequest(r: ApprovalRequest): Promise<boolean> {
  try {
    if (r.v !== 1 || typeof r.pc_pub !== "string" || typeof r.id_pub !== "string" || typeof r.nonce !== "string" || typeof r.sig !== "string") return false;
    const pub = await subtle().importKey("raw", fromB64url(r.id_pub), P256, false, ["verify"]);
    await subtle().importKey("raw", fromB64url(r.pc_pub), ECDH, false, []);
    return await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, pub, fromB64url(r.sig), signedBytes(r));
  } catch {
    return false;
  }
}

/**
 * The code both sides show the first time (and whenever the identity key is new): 6 digits from
 * SHA-256(id_pub ∥ pc_pub). A relay that swaps either key shows a different code on the phone.
 */
export async function approvalCode(r: Pick<ApprovalRequest, "id_pub" | "pc_pub">): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", concat(utf8(V), fromB64url(r.id_pub), fromB64url(r.pc_pub))));
  const n = ((h[0]! << 24) | (h[1]! << 16) | (h[2]! << 8) | h[3]!) >>> 0;
  const s = String(n % 1_000_000).padStart(6, "0");
  return `${s.slice(0, 3)} ${s.slice(3)}`;
}

/** A short name of the identity key, for the phone's list of known computers. */
export async function deviceFingerprint(idPub: string): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", fromB64url(idPub)));
  return toHex(h.subarray(0, 8));
}

async function sealKey(shared: Uint8Array, phonePub: Uint8Array, pcPub: Uint8Array): Promise<Bytes> {
  return hkdf(concat(shared, phonePub, pcPub), `${V} seal`);
}

/** The phone approves an unlock: the vault key, sealed to this request's ECDH key. */
export async function sealUnlockAnswer(id: string, r: ApprovalRequest, keys: ApprovalKeys): Promise<ApprovalAnswer> {
  if (r.detail.kind !== "unlock") throw new Error("not an unlock request");
  const pcPub = fromB64url(r.pc_pub);
  const peer = await subtle().importKey("raw", pcPub, ECDH, false, []);
  const eph = (await subtle().generateKey(ECDH, true, ["deriveBits"])) as CryptoKeyPair;
  const phonePub = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
  const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: peer }, eph.privateKey, 256));
  const k = await sealKey(shared, phonePub, pcPub);
  shared.fill(0);
  const body = utf8(JSON.stringify({ account_id: keys.account_id, vk: toB64url(keys.vk), kdf: keys.kdf }));
  try {
    return { approve: true, phone_pub: toB64url(phonePub), sealed: await wrap(k, body, await transcript(id, r)) };
  } finally {
    k.fill(0);
    body.fill(0);
  }
}

/** The computer opens an unlock answer. Throws when it was not sealed for this request. */
export async function openUnlockAnswer(id: string, r: ApprovalRequest, ecdh: CryptoKey, a: ApprovalAnswer): Promise<ApprovalKeys> {
  if (!a.approve || !("sealed" in a)) throw new Error("not an unlock answer");
  const phonePub = fromB64url(a.phone_pub);
  const peer = await subtle().importKey("raw", phonePub, ECDH, false, []);
  const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: peer }, ecdh, 256));
  const k = await sealKey(shared, phonePub, fromB64url(r.pc_pub));
  shared.fill(0);
  let pt: Bytes;
  try {
    pt = await unwrap(k, a.sealed, await transcript(id, r));
  } finally {
    k.fill(0);
  }
  const o = JSON.parse(fromUtf8(pt)) as { account_id?: unknown; vk?: unknown; kdf?: unknown };
  pt.fill(0);
  if (typeof o.account_id !== "string" || typeof o.vk !== "string" || !isKdfParams(o.kdf)) throw new Error("malformed unlock answer");
  const vk = fromB64url(o.vk);
  if (vk.length !== 32) throw new Error("malformed unlock answer");
  return { account_id: o.account_id, vk, kdf: o.kdf };
}

async function tagKey(vk: Uint8Array): Promise<CryptoKey> {
  const raw = await hkdf(vk, `${V} tag`);
  try {
    return await subtle().importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  } finally {
    raw.fill(0);
  }
}

/** The phone approves a fill: an HMAC only someone holding the vault key can make. */
export async function fillAnswer(id: string, r: ApprovalRequest, vk: Uint8Array): Promise<ApprovalAnswer> {
  if (r.detail.kind !== "fill") throw new Error("not a fill request");
  const tag = await subtle().sign("HMAC", await tagKey(vk), utf8(`${await transcript(id, r)}|approve`));
  return { approve: true, tag: toB64url(new Uint8Array(tag)) };
}

/** The computer checks a fill answer against its own vault key. */
export async function checkFillAnswer(id: string, r: ApprovalRequest, vk: Uint8Array, a: ApprovalAnswer): Promise<boolean> {
  if (!a.approve || !("tag" in a) || typeof a.tag !== "string") return false;
  try {
    return await subtle().verify("HMAC", await tagKey(vk), fromB64url(a.tag), utf8(`${await transcript(id, r)}|approve`));
  } catch {
    return false;
  }
}
