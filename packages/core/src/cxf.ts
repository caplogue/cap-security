// FIDO Alliance Credential Exchange Format (CXF 1.0, Proposed Standard + errata 2026-03-09) — #1670.
// The JSON other password managers (Apple, Bitwarden, 1Password, Dashlane…) use to hand over
// passwords, one-time codes, notes and passkeys. Only the parts CAP SECURITY keeps are mapped:
//   basic-auth → username / password, passkey → body.passkey (StoredPasskey), totp → body.totp,
//   note → body.notes, scope.urls → url (+ "Other URLs:" in the notes).
// Anything else (cards, addresses, SSH keys, Wi-Fi…, a second password, a passkey that is not
// ES256) is reported in `partial` with the reason, never dropped silently. Unknown fields are ignored
// (the spec requires it). Like the other importers this runs on the device only.
import type { ItemBody } from "./client.ts";
import type { ExportItem } from "./export.ts";
import { fromB64url, randomBytes, toB64url, trimTrailing } from "./encoding.ts";
import { itemKind } from "./kinds.ts";
import { LARGE_BLOB_MAX, type StoredPasskey } from "./passkey.ts";
import { parseTotp } from "./totp.ts";

export const CXF_VERSION = { major: 1, minor: 0 } as const;
/** The exporter's domain (CXF exporterRpId). A function, so bundles that never export (the extension) drop it. */
export const cxfExporterRpId = (): string => globalThis.location?.hostname || "localhost";
export const CXF_EXPORTER_NAME = "CAP SECURITY";

interface Problem {
  where: string;
  reason: string;
}

export interface CxfRead {
  items: ExportItem[];
  skipped: Problem[];
  partial: Problem[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const s = (v: unknown): string => (typeof v === "string" ? v : "");
const field = (v: unknown): string => (isObj(v) ? s(v.value) : s(v));

/** A CXF header: { version: {major, minor}, exporterRpId, accounts: [...] }. */
export function isCxf(j: unknown): j is Obj {
  return isObj(j) && isObj(j.version) && typeof j.version.major === "number" && typeof j.exporterRpId === "string" && Array.isArray(j.accounts);
}

/** base64url, also accepting standard base64 with padding (some exporters write that). */
export function normB64url(v: string): string {
  return trimTrailing(v.trim().replace(/\+/g, "-").replace(/\//g, "_"), "=");
}
const B64URL = /^[A-Za-z0-9_-]+$/;

const EC = { name: "ECDSA", namedCurve: "P-256" } as const;

/** Whether a PKCS#8 key is an ECDSA P-256 key this vault can sign with. */
async function isEs256(pkcs8: string): Promise<boolean> {
  try {
    await crypto.subtle.importKey("pkcs8", fromB64url(pkcs8), EC, false, ["sign"]);
    return true;
  } catch {
    return false;
  }
}

async function inflateRaw(b: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const out = new Response(new Blob([b.slice().buffer as ArrayBuffer]).stream().pipeThrough(ds));
  return new Uint8Array(await out.arrayBuffer());
}

async function deflateRaw(b: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate-raw");
  const out = new Response(new Blob([b.slice().buffer as ArrayBuffer]).stream().pipeThrough(cs));
  return new Uint8Array(await out.arrayBuffer());
}

export interface PasskeyInput {
  credentialId: string;
  rpId: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  key: string;
  created_at?: number;
}

/**
 * A passkey from another manager → StoredPasskey, or the reason it cannot be used here.
 * The key must be a PKCS#8 ECDSA P-256 (ES256) key; the vault's authenticator signs only with that.
 */
export async function toStoredPasskey(p: PasskeyInput): Promise<StoredPasskey | string> {
  const credentialId = normB64url(p.credentialId);
  const userHandle = normB64url(p.userHandle);
  const key = normB64url(p.key);
  const rpId = p.rpId.trim().toLowerCase();
  if (!credentialId || !B64URL.test(credentialId)) return "the passkey has no usable credential id";
  if (!rpId) return "the passkey names no site (rpId)";
  if (!key || !B64URL.test(key)) return "the passkey's private key is missing";
  if (userHandle && !B64URL.test(userHandle)) return "the passkey's user handle is malformed";
  if (!(await isEs256(key))) return "the passkey's key is not an ES256 (ECDSA P-256) key, the only kind the vault can sign with; sign in with the password and add a new passkey";
  return {
    credentialId, rpId, userHandle, userName: p.userName, userDisplayName: p.userDisplayName,
    privateKey: key, alg: -7, created_at: p.created_at ?? Date.now(),
  };
}

const TOTP_ALGS: Record<string, string> = { sha1: "SHA1", sha256: "SHA256", sha512: "SHA512" };

function totpUriFrom(t: Obj, fallbackUser: string): string | string[] {
  const alg = TOTP_ALGS[s(t.algorithm).toLowerCase() || "sha1"];
  if (!alg) return [`the one-time code uses an unknown algorithm (${s(t.algorithm)}) and was ignored`];
  const secret = s(t.secret).replace(/[\s=]/g, "").toUpperCase();
  const digits = typeof t.digits === "number" ? t.digits : 6;
  const period = typeof t.period === "number" ? t.period : 30;
  const issuer = s(t.issuer);
  const user = s(t.username) || fallbackUser;
  const label = encodeURIComponent(issuer ? `${issuer}:${user}` : user || "account");
  const q = new URLSearchParams({ secret, algorithm: alg, digits: String(digits), period: String(period), ...(issuer ? { issuer } : {}) });
  const uri = `otpauth://totp/${label}?${q.toString()}`;
  try {
    parseTotp(uri);
    return uri;
  } catch (e) {
    return [`the one-time code cannot be generated here (${(e as Error).message})`];
  }
}


/** Reads a CXF document (already parsed JSON). */
export async function readCxf(j: Obj): Promise<CxfRead> {
  const items: ExportItem[] = [];
  const skipped: Problem[] = [];
  const partial: Problem[] = [];
  const v = j.version as Obj;
  if (v.major !== CXF_VERSION.major) throw new Error(`this Credential Exchange file is version ${String(v.major)}.${String(v.minor)}; only ${CXF_VERSION.major}.x can be read`);
  let n = 0;
  for (const acc of j.accounts as unknown[]) {
    if (!isObj(acc) || !Array.isArray(acc.items)) continue;
    for (const it of acc.items) {
      n++;
      const title = isObj(it) ? s(it.title) : "";
      const where = `item ${n}${title ? ` (${title})` : ""}`;
      if (!isObj(it) || !Array.isArray(it.credentials)) {
        skipped.push({ where, reason: "malformed item" });
        continue;
      }
      // what this item loses: reported only when the item itself is imported
      const mine: Problem[] = [];
      const lost = (reason: string) => mine.push({ where, reason });
      const urls = isObj(it.scope) && Array.isArray(it.scope.urls) ? it.scope.urls.map(s).filter(Boolean) : [];
      let username = "";
      let password = "";
      let totp = "";
      const notes: string[] = [];
      const passkeys: StoredPasskey[] = [];
      const extras: Record<string, number> = {};
      for (const c of it.credentials) {
        if (!isObj(c)) continue;
        const type = s(c.type);
        if (type === "basic-auth") {
          const u = field(c.username);
          const p = field(c.password);
          if (!username && !password) {
            username = u;
            password = p;
          } else if (u || p) {
            notes.push(`Another login: ${u}${p ? ` / ${p}` : ""}`);
          }
        } else if (type === "passkey") {
          const pk = await toStoredPasskey({
            credentialId: s(c.credentialId), rpId: s(c.rpId), userHandle: s(c.userHandle), userName: s(c.username),
            userDisplayName: s(c.userDisplayName), key: s(c.key), created_at: typeof it.creationAt === "number" ? it.creationAt * 1000 : undefined,
          });
          if (typeof pk === "string") {
            lost(pk);
            continue;
          }
          const ext = isObj(c.fido2Extensions) ? c.fido2Extensions : {};
          if (isObj(ext.hmacCredentials)) {
            const h = ext.hmacCredentials;
            const uv = normB64url(s(h.credWithUV));
            if (s(h.algorithm) === "hmac-sha256" && uv && B64URL.test(uv) && fromB64url(uv).length === 32) pk.prfSecret = uv;
            else lost("the passkey's PRF (hmac-secret) values are in a form the vault cannot use; a site that relies on them will not get the same values");
          }
          if (isObj(ext.largeBlob)) {
            try {
              const raw = await inflateRaw(fromB64url(normB64url(s(ext.largeBlob.data))));
              if (raw.length > LARGE_BLOB_MAX) lost(`the passkey's large blob is larger than ${LARGE_BLOB_MAX} bytes and was left out`);
              else pk.largeBlob = toB64url(raw);
            } catch {
              lost("the passkey's large blob could not be read and was left out");
            }
          }
          if (ext.credBlob !== undefined) lost("the passkey's credBlob is not supported and was left out");
          passkeys.push(pk);
        } else if (type === "totp") {
          const t = totpUriFrom(c, username);
          if (Array.isArray(t)) lost(t[0]!);
          else if (!totp) totp = t;
          else notes.push(`Another one-time code: ${t}`);
        } else if (type === "note") {
          const t = field(c.content);
          if (t) notes.push(t);
        } else if (type) {
          extras[type] = (extras[type] ?? 0) + 1;
        }
      }
      for (const t of Object.keys(extras)) lost(`this item's "${t}" part is not imported (not supported from Credential Exchange files yet)`);
      if (urls.length > 1) notes.push(`Other URLs:\n${urls.slice(1).join("\n")}`);
      if (s(it.subtitle)) notes.unshift(s(it.subtitle));
      const base: ItemBody = { title: title.trim() || (urls[0] ? hostOf(urls[0]) : "") || username || passkeys[0]?.rpId || "Untitled" };
      if (username) base.username = username;
      if (password) base.password = password;
      if (urls[0]) base.url = urls[0];
      else if (passkeys[0]) base.url = `https://${passkeys[0].rpId}`;
      if (totp) base.totp = totp;
      if (notes.length) base.notes = notes.join("\n\n");
      if (it.favorite === true) base.favorite = true;
      // only a note (no login, code, passkey or site): a secure note
      if (!username && !password && !totp && !passkeys.length && !urls.length && notes.length) base.kind = "note";
      if (!username && !password && !totp && !notes.length && !passkeys.length && !urls.length) {
        skipped.push({ where, reason: "nothing in the item could be imported" });
        continue;
      }
      partial.push(...mine);
      // One passkey per item in this vault: a second one becomes its own item.
      items.push({ body: passkeys[0] ? { ...base, passkey: passkeys[0] } : base });
      for (const pk of passkeys.slice(1)) {
        items.push({ body: { title: base.title, url: `https://${pk.rpId}`, ...(pk.userName ? { username: pk.userName } : {}), passkey: pk } });
      }
    }
  }
  return { items, skipped, partial };
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

const strField = (value: string, fieldType: string) => ({ id: toB64url(randomBytes(16)), fieldType, value });

/**
 * Writes items as a CXF 1.0 document. Login items and notes only (with their passkey, one-time code
 * and notes); cards, addresses and other kinds are left out and listed in `left`. The file holds
 * every secret in clear, passkey private keys included: callers warn like for the other clear exports.
 */
export async function exportCxf(items: ExportItem[], opts: { email?: string; now?: number } = {}): Promise<{ text: string; left: string[] }> {
  const out: Obj[] = [];
  const left: string[] = [];
  for (const { body: b } of items) {
    const kind = itemKind(b);
    if (kind !== "login" && kind !== "note") {
      left.push(String(b.title ?? ""));
      continue;
    }
    const creds: Obj[] = [];
    const username = typeof b.username === "string" ? b.username : "";
    const password = typeof b.password === "string" ? b.password : "";
    if (username || password) {
      creds.push({
        type: "basic-auth",
        ...(username ? { username: strField(username, "string") } : {}),
        ...(password ? { password: strField(password, "concealed-string") } : {}),
      });
    }
    const pk = b.passkey as StoredPasskey | undefined;
    if (pk && typeof pk === "object" && typeof pk.privateKey === "string") {
      const ext: Obj = {};
      if (pk.prfSecret) ext.hmacCredentials = { algorithm: "hmac-sha256", credWithUV: pk.prfSecret, credWithoutUV: pk.prfSecret };
      if (pk.largeBlob !== undefined) {
        const raw = fromB64url(pk.largeBlob);
        ext.largeBlob = { uncompressedSize: raw.length, data: toB64url(await deflateRaw(raw)) };
      }
      creds.push({
        type: "passkey", credentialId: pk.credentialId, rpId: pk.rpId, username: pk.userName, userDisplayName: pk.userDisplayName,
        userHandle: pk.userHandle, key: pk.privateKey, ...(Object.keys(ext).length ? { fido2Extensions: ext } : {}),
      });
    }
    if (typeof b.totp === "string" && b.totp) {
      try {
        const t = parseTotp(b.totp);
        creds.push({
          type: "totp", secret: t.secret, period: t.period, digits: t.digits, algorithm: t.algorithm.toLowerCase(),
          ...(t.account || username ? { username: t.account || username } : {}), ...(t.issuer ? { issuer: t.issuer } : {}),
        });
      } catch {
        /* not a usable code: it stays in the vault only */
      }
    }
    if (typeof b.notes === "string" && b.notes) creds.push({ type: "note", content: strField(b.notes, "string") });
    const url = typeof b.url === "string" ? b.url : "";
    out.push({
      id: toB64url(randomBytes(16)),
      title: String(b.title ?? ""),
      ...(b.favorite === true ? { favorite: true } : {}),
      ...(url ? { scope: { urls: [url], androidApps: [] } } : {}),
      credentials: creds,
    });
  }
  const doc = {
    version: CXF_VERSION,
    exporterRpId: cxfExporterRpId(),
    exporterDisplayName: CXF_EXPORTER_NAME,
    timestamp: Math.floor((opts.now ?? Date.now()) / 1000),
    accounts: [{ id: toB64url(randomBytes(16)), username: "", email: opts.email ?? "", collections: [], items: out }],
  };
  return { text: JSON.stringify(doc, null, 2), left };
}
