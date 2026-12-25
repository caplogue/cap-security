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
// - cap-approval-v2 (#3638, docs/PQ_MIGRATION.md): a new computer also puts a fresh X-Wing (ML-KEM-768 +
//   X25519) public key in the request and signs it a second time (sig2 over the v2 bytes, which include it).
//   A new phone then seals the unlock answer under HKDF(P-256 ECDH secret ∥ X-Wing secret ∥ …) — both must
//   break to open it, so a copy kept today does not open with a future quantum computer. An old phone checks
//   sig (the v1 bytes) and answers v1, which the new computer still opens: no device is locked out.
//   A server that strips pq_pub and sig2 only gets a v1 answer (today's strength); APPROVAL_V1_OFF is the
//   switch to refuse v1 answers once every device speaks v2 (made, not set: the condition is in the plan).
// - fill: the computer is already unlocked; the phone answers with an HMAC under a key derived from the vault
//   key. The server cannot make one, so it cannot approve a copy by itself.
import { hkdf, unwrap, wrap } from "./crypto.ts";
import { concat, fromB64url, fromUtf8, toB64url, toHex, utf8, type Bytes } from "./encoding.ts";
import { type KdfParams, isKdfParams } from "./params.ts";
import { XWING, xwingDecapsulate, xwingEncapsulate, xwingKeyPair } from "./xwing.ts";

const subtle = () => globalThis.crypto.subtle;
const V = "cap-approval-v1";
const V2 = "cap-approval-v2";
/** Refuse v1 unlock answers on the computer. Not set: v1 goes only when every device of an account speaks v2 (docs/PQ_MIGRATION.md §2). */
export const APPROVAL_V1_OFF = false;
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
  /** v2 (#3638): X-Wing public key for this request only (1,216 bytes, base64url) */
  pq_pub?: string;
  /** v2: ECDSA P-256 / SHA-256 over signedBytesV2() (the v1 bytes plus pq_pub) */
  sig2?: string;
}

/** The phone's answer. */
export type ApprovalAnswer =
  | { approve: false }
  | { approve: true; phone_pub: string; sealed: string; v?: 1 }
  | { approve: true; v: 2; phone_pub: string; ct: string; sealed: string }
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

/** The v2 bytes: the v1 fields and the X-Wing public key, under the v2 label. */
function signedBytesV2(r: Omit<ApprovalRequest, "sig" | "sig2">): Bytes {
  const d = normalDetail(r.detail);
  const detail = [d.kind, d.device, d.email, d.item_id ?? "", d.title ?? "", d.field ?? ""];
  return utf8(JSON.stringify([V2, r.v, detail, r.pc_pub, r.id_pub, r.nonce, r.pq_pub ?? ""]));
}

/** What an answer is bound to: the server's request id and the signed request. */
async function transcript(id: string, r: ApprovalRequest): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", concat(signedBytes(r), fromB64url(r.sig))));
  return `${V}|${id}|${toHex(h)}`;
}
async function transcriptV2(id: string, r: ApprovalRequest): Promise<string> {
  const h = new Uint8Array(await subtle().digest("SHA-256", concat(signedBytesV2(r), fromB64url(r.sig2!))));
  return `${V2}|${id}|${toHex(h)}`;
}

/** The request carries the v2 half (an X-Wing key of the right size and its signature). Checked by verifyApprovalRequest. */
export function approvalVersion(r: ApprovalRequest): 1 | 2 {
  if (typeof r.pq_pub !== "string" || typeof r.sig2 !== "string") return 1;
  try {
    return fromB64url(r.pq_pub).length === XWING.publicKey ? 2 : 1;
  } catch {
    return 1;
  }
}

/** A device identity key pair, exportable so cap-mcp can keep it in ~/.cap (0600). */
export async function newDeviceIdentity(): Promise<{ privateJwk: JsonWebKey; publicJwk: JsonWebKey }> {
  const kp = (await subtle().generateKey(P256, true, ["sign", "verify"])) as CryptoKeyPair;
  return { privateJwk: await subtle().exportKey("jwk", kp.privateKey), publicJwk: await subtle().exportKey("jwk", kp.publicKey) };
}

/**
 * The computer: a signed request plus the keys that open the answer (kept in memory only): the ECDH private key
 * and, for v2 (the default), the X-Wing seed. o.v1 makes a v1-only request (as an old computer does; tests).
 */
export async function newApprovalRequest(
  identity: { privateJwk: JsonWebKey; publicJwk: JsonWebKey },
  detail: ApprovalDetail,
  o: { v1?: boolean } = {},
): Promise<{ request: ApprovalRequest; ecdh: CryptoKey; pq?: Bytes }> {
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
  if (o.v1) return { request: { ...unsigned, sig: toB64url(sig) }, ecdh: eph.privateKey };
  const pq = xwingKeyPair();
  const withPq = { ...unsigned, pq_pub: toB64url(pq.publicKey) };
  const sig2 = new Uint8Array(await subtle().sign({ name: "ECDSA", hash: "SHA-256" }, signKey, signedBytesV2(withPq)));
  return { request: { ...withPq, sig: toB64url(sig), sig2: toB64url(sig2) }, ecdh: eph.privateKey, pq: pq.seed };
}

/** The phone: true when the request is well formed and signed by its id_pub. */
export async function verifyApprovalRequest(r: ApprovalRequest): Promise<boolean> {
  try {
    if (r.v !== 1 || typeof r.pc_pub !== "string" || typeof r.id_pub !== "string" || typeof r.nonce !== "string" || typeof r.sig !== "string") return false;
    const pub = await subtle().importKey("raw", fromB64url(r.id_pub), P256, false, ["verify"]);
    await subtle().importKey("raw", fromB64url(r.pc_pub), ECDH, false, []);
    if (!(await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, pub, fromB64url(r.sig), signedBytes(r)))) return false;
    // the v2 half: absent (an old computer), or whole and signed. Half of it, or a bad size or signature, is refused.
    if (r.pq_pub === undefined && r.sig2 === undefined) return true;
    if (approvalVersion(r) !== 2) return false;
    return await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, pub, fromB64url(r.sig2!), signedBytesV2(r));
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
/** v2: both secrets into one HKDF (as sealKeyV2 in keys.ts binds SHA-256 of the recipient's X-Wing key). */
async function sealKeyV2(shared: Uint8Array, ss: Uint8Array, phonePub: Uint8Array, pcPub: Uint8Array, pqPub: Uint8Array): Promise<Bytes> {
  const pqh = new Uint8Array(await subtle().digest("SHA-256", pqPub as Bytes));
  return hkdf(concat(shared, ss, phonePub, pcPub, pqh), `${V2} seal`);
}

/** The phone approves an unlock: the vault key, sealed to this request's ECDH key. */
export async function sealUnlockAnswer(id: string, r: ApprovalRequest, keys: ApprovalKeys): Promise<ApprovalAnswer> {
  if (r.detail.kind !== "unlock") throw new Error("not an unlock request");
  const pcPub = fromB64url(r.pc_pub);
  const peer = await subtle().importKey("raw", pcPub, ECDH, false, []);
  const eph = (await subtle().generateKey(ECDH, true, ["deriveBits"])) as CryptoKeyPair;
  const phonePub = new Uint8Array(await subtle().exportKey("raw", eph.publicKey));
  const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: peer }, eph.privateKey, 256));
  const body = utf8(JSON.stringify({ account_id: keys.account_id, vk: toB64url(keys.vk), kdf: keys.kdf }));
  if (approvalVersion(r) === 2) {
    const pqPub = fromB64url(r.pq_pub!);
    const { cipherText, sharedSecret } = xwingEncapsulate(pqPub);
    const k2 = await sealKeyV2(shared, sharedSecret, phonePub, pcPub, pqPub);
    shared.fill(0);
    sharedSecret.fill(0);
    try {
      return { approve: true, v: 2, phone_pub: toB64url(phonePub), ct: toB64url(cipherText), sealed: await wrap(k2, body, await transcriptV2(id, r)) };
    } finally {
      k2.fill(0);
      body.fill(0);
    }
  }
  const k = await sealKey(shared, phonePub, pcPub);
  shared.fill(0);
  try {
    return { approve: true, phone_pub: toB64url(phonePub), sealed: await wrap(k, body, await transcript(id, r)) };
  } finally {
    k.fill(0);
    body.fill(0);
  }
}

/**
 * The computer opens an unlock answer (v2 with opt.pq = the request's X-Wing seed, or v1 from an old phone).
 * Throws when it was not sealed for this request, or on a v1 answer when o.v1Off (default APPROVAL_V1_OFF).
 */
export async function openUnlockAnswer(id: string, r: ApprovalRequest, ecdh: CryptoKey, a: ApprovalAnswer, opt: { pq?: Uint8Array; v1Off?: boolean } = {}): Promise<ApprovalKeys> {
  if (!a.approve || !("sealed" in a)) throw new Error("not an unlock answer");
  const phonePub = fromB64url(a.phone_pub);
  const peer = await subtle().importKey("raw", phonePub, ECDH, false, []);
  const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: peer }, ecdh, 256));
  let k: Bytes, aad: string;
  if ("ct" in a && a.v === 2) {
    if (!opt.pq || approvalVersion(r) !== 2) {
      shared.fill(0);
      throw new Error("a v2 answer to a request without the X-Wing key");
    }
    const ss = xwingDecapsulate(fromB64url(a.ct), opt.pq);
    k = await sealKeyV2(shared, ss, phonePub, fromB64url(r.pc_pub), fromB64url(r.pq_pub!));
    ss.fill(0);
    aad = await transcriptV2(id, r);
  } else {
    if (opt.v1Off ?? APPROVAL_V1_OFF) {
      shared.fill(0);
      throw new Error("v1 approval answers are switched off");
    }
    k = await sealKey(shared, phonePub, fromB64url(r.pc_pub));
    aad = await transcript(id, r);
  }
  shared.fill(0);
  let pt: Bytes;
  try {
    pt = await unwrap(k, a.sealed, aad);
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
