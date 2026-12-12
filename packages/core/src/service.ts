// Service accounts (v1.1): a token that opens chosen shared vaults without a person
// (the command line, the local MCP, CI). Modelled on 1Password service accounts.
//
// The token is made on the owner's device and shown once. It holds the server
// address, the service account's id and a 256-bit secret. From the secret come
//   - the auth key (HKDF "cap/v1/sa-auth"): what the server checks at sign-in
//     (it keeps only the peppered hash, as for a master password),
//   - an X25519 key pair (seed HKDF "cap/v1/sa-x25519"): vault keys are sealed
//     to its public key exactly as to a member's (v1), and
//   - #1818 (audit T-60): an X-Wing key pair (seed HKDF "cap/v2/sa-xwing"): service
//     accounts made since then have it on the server too, and their vault keys are
//     sealed with it (v2, "x2."), so a copy of D1 kept for a quantum computer opens nothing.
//     The seed comes from the token like the X25519 one: nothing else has to hold it.
// So the server never holds anything that opens the vaults: whoever runs the
// token opens them on their own machine, and only the vaults it was given.
import { hkdf } from "./crypto.ts";
import { type Bytes, concat, fromB64url, fromUtf8, ID_RE, newId, randomBytes, toB64url, utf8 } from "./encoding.ts";
import { publicKeyOf } from "./keys.ts";
import { xwingPublicKey } from "./xwing.ts";

export const SERVICE_TOKEN_PREFIX = "capsa_";
export const SERVICE_LABEL = { auth: "cap/v1/sa-auth", x25519: "cap/v1/sa-x25519", xwing: "cap/v2/sa-xwing" } as const;
const SECRET_BYTES = 32;
/** PKCS#8 header of an X25519 private key (RFC 8410): the 32-byte seed follows. */
const X25519_PKCS8_HEAD = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

export interface ServiceToken {
  server: string;
  accountId: string;
  secret: Bytes;
}

export interface ServiceKeys {
  /** sent at sign-in; the server compares its peppered hash */
  ak: Bytes;
  /** PKCS#8 X25519 private key: opens the vault keys sealed to this service account */
  privateKey: Bytes;
  publicKey: Bytes;
  /** #1818: the 32-byte X-Wing seed (opens "x2." seals) and its public key */
  seed2: Bytes;
  publicKeyV2: Bytes;
}

export function formatServiceToken(t: ServiceToken): string {
  return SERVICE_TOKEN_PREFIX + toB64url(utf8(JSON.stringify({ v: 1, s: t.server, a: t.accountId, k: toB64url(t.secret) })));
}

/** Throws "invalid service account token" on anything malformed. */
export function parseServiceToken(token: string): ServiceToken {
  const raw = token.trim();
  const bad = () => new Error("invalid service account token");
  if (!raw.startsWith(SERVICE_TOKEN_PREFIX) || raw.length > 2048) throw bad();
  let o: { v?: unknown; s?: unknown; a?: unknown; k?: unknown };
  try {
    o = JSON.parse(fromUtf8(fromB64url(raw.slice(SERVICE_TOKEN_PREFIX.length))));
  } catch {
    throw bad();
  }
  if (o?.v !== 1 || typeof o.s !== "string" || typeof o.a !== "string" || !ID_RE.test(o.a) || typeof o.k !== "string") throw bad();
  let secret: Bytes;
  try {
    secret = fromB64url(o.k);
  } catch {
    throw bad();
  }
  if (secret.length !== SECRET_BYTES) throw bad();
  return { server: o.s, accountId: o.a, secret };
}

export async function serviceKeys(secret: Uint8Array): Promise<ServiceKeys> {
  if (secret.length !== SECRET_BYTES) throw new Error("invalid service account token");
  const ak = await hkdf(secret, SERVICE_LABEL.auth);
  const seed = await hkdf(secret, SERVICE_LABEL.x25519);
  const privateKey = concat(X25519_PKCS8_HEAD, seed);
  seed.fill(0);
  const seed2 = await hkdf(secret, SERVICE_LABEL.xwing);
  return { ak, privateKey, publicKey: await publicKeyOf(privateKey), seed2, publicKeyV2: xwingPublicKey(seed2) };
}

/** A new service account: its id, its token (show once) and the keys that go with it. */
export async function newServiceAccount(server: string): Promise<{ accountId: string; token: string; keys: ServiceKeys }> {
  const accountId = newId();
  const secret = randomBytes(SECRET_BYTES);
  const token = formatServiceToken({ server, accountId, secret });
  const keys = await serviceKeys(secret);
  secret.fill(0);
  return { accountId, token, keys };
}
