// ---------- vaults (v0.6) ----------
// Items belong to a vault. Every account owns a personal vault whose id is the
// account id; shared vaults have a key sealed to each member's public key. The
// server checks membership on every read and write, and answers 404 for a vault
// the caller is not a member of (whether or not it exists).

import { type Hono } from "hono";
import { fromB64url, ID_RE, toB64url } from "@cap/core/encoding";
import { isBlob } from "../util.ts";
import { emergencyGranted, type EmergencyRow } from "./emergency.ts";
import { type App, audit, type C, json, requireSession, unauthorized } from "../http.ts";
import { edition } from "../edition.ts";

export type Role = "owner" | "write" | "read";
const WRITE_ROLES: readonly Role[] = ["owner", "write"];
/** X25519 public key, raw 32 bytes in base64url */
export const PUBLIC_KEY_RE = /^[A-Za-z0-9_-]{43}$/;
/** X-Wing public key (ML-KEM-768 ∥ X25519, 1,216 bytes) in base64url: 1,622 characters (#1759, PQ_SHARING.md §2.1) */
export const PUBLIC_KEY_V2_BYTES = 1216;
export const PUBLIC_KEY_V2_RE = /^[A-Za-z0-9_-]{1622}$/;
/** A canonical base64url X-Wing public key (exactly 1,216 bytes, no stray bits in the last character). */
export function isPublicKeyV2(v: unknown): v is string {
  if (typeof v !== "string" || !PUBLIC_KEY_V2_RE.test(v)) return false;
  try {
    const b = fromB64url(v);
    return b.length === PUBLIC_KEY_V2_BYTES && toB64url(b) === v;
  } catch {
    return false;
  }
}
/** X-Wing ciphertext (1,120 bytes) in base64url */
const SEAL_V2_CT = 1494;
/**
 * A sealed key, either shape (core keys.ts sealVersion):
 * v1 "<base64url ephemeral X25519 key>.<wrap>" (~110 chars),
 * v2 "x2.<base64url X-Wing ciphertext>.<wrap>" (~1,580 chars; PQ_SHARING.md §2.1).
 * The wrap of a 32-byte key is 82 characters; both allow room up to 128.
 */
const SEALED_V1_RE = /^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{1,128}$/;
const SEALED_V2_RE = new RegExp(`^x2\\.[A-Za-z0-9_-]{${SEAL_V2_CT}}\\.[A-Za-z0-9_-]{1,128}$`);
export const SEALED_MAX = 3 + SEAL_V2_CT + 1 + 128;
export const isSealed = (v: unknown): v is string =>
  typeof v === "string" && v.length <= SEALED_MAX && (v.startsWith("x2.") ? SEALED_V2_RE.test(v) : v.length <= 256 && SEALED_V1_RE.test(v));

/**
 * #1765 (PQ_SHARING.md §3.5 phase 3): marks a shared vault v1-off once it has at least two people and every
 * one of them holds an X-Wing seal ("x2.") of its key. Never cleared. Service accounts are not counted towards
 * the two, but (#1818) each must hold an "x2." seal too: one made before #1818 (v1 only) keeps the vault open to
 * v1 until it is made again. A vault with only its owner stays open to members on older apps (core V1_OFF_MIN_PEOPLE).
 */
export const V1_OFF_SQL = `UPDATE vault SET v1_off = 1
  WHERE id = ?1 AND kind = 'shared' AND v1_off = 0
    AND (SELECT COUNT(*) FROM vault_member m JOIN account a ON a.id = m.account_id WHERE m.vault_id = ?1 AND a.service_owner IS NULL) >= 2
    AND NOT EXISTS (SELECT 1 FROM vault_member m JOIN account a ON a.id = m.account_id
      WHERE m.vault_id = ?1
        AND (m.wrapped_vault_key IS NULL OR substr(m.wrapped_vault_key, 1, 3) <> 'x2.'))`;

/** ?vault=<id>, defaulting to the caller's personal vault (older clients send none). */
function vaultParam(c: C): string | null {
  const v = c.req.query("vault");
  if (v === undefined || v === "") return c.get("session").accountId;
  return ID_RE.test(v) ? v : null;
}

async function roleIn(c: C, vaultId: string, accountId: string): Promise<Role | null> {
  const r = await c.env.DB.prepare("SELECT role FROM vault_member WHERE vault_id = ? AND account_id = ?")
    .bind(vaultId, accountId)
    .first<{ role: Role }>();
  // #3101: a read row may be a loan past its end: end it first (the edition's expireLoans), then it is gone
  if (r?.role === "read" && edition.expireLoans && (await edition.expireLoans(c.env.DB, Date.now()))) return roleIn(c, vaultId, accountId);
  if (r) return r.role;
  // Emergency access: a grantee whose access is granted may open the grantor's
  // personal vault (id = grantor id) — read for "view", read/write for "takeover".
  const e = await c.env.DB.prepare(
    `SELECT access, status, requested_at, wait_days FROM emergency_access WHERE grantor_id = ? AND grantee_id = ?`,
  )
    .bind(vaultId, accountId)
    .first<EmergencyRow>();
  if (e && emergencyGranted(e, Date.now())) return e.access === "takeover" ? "write" : "read";
  return null;
}

/** Resolves the vault of this request and checks the caller may read (or write) it. */
export async function vaultAccess(c: C, write: boolean): Promise<{ vaultId: string } | { res: Response }> {
  const vaultId = vaultParam(c);
  if (!vaultId) return { res: c.json({ error: "invalid vault id" }, 400) };
  return vaultAccessOf(c, c.get("session").accountId, vaultId, write);
}

/** vaultAccess for a given account and vault (#3352: src/first.ts reads a sign-in's vaults through the same check). */
export async function vaultAccessOf(c: C, accountId: string, vaultId: string, write: boolean): Promise<{ vaultId: string } | { res: Response }> {
  const s = { accountId };
  const role = await roleIn(c, vaultId, s.accountId);
  if (!role) {
    await audit(c, s.accountId, "vault_denied");
    return { res: c.json({ error: "vault not found" }, 404) };
  }
  if (write && !WRITE_ROLES.includes(role)) return { res: c.json({ error: "read-only member" }, 403) };
  return { vaultId };
}

/** The answer of GET /api/vaults for an account (null: no such account). #3352: also what a sign-in's `first.vaults` is. */
export async function vaultsBody(c: C, accountId: string) {
  // #3101: loans past their end lose their rows before the list is read
  if (edition.expireLoans) await edition.expireLoans(c.env.DB, Date.now());
  const [acct, members] = await c.env.DB.batch<Record<string, unknown>>([
    c.env.DB.prepare("SELECT public_key, wrapped_private_key, public_key_v2, wrapped_private_key_v2 FROM account WHERE id = ?").bind(accountId),
    c.env.DB.prepare(
      `SELECT v.id, v.kind, v.key_gen, v.v1_off, v.rotate_due, m.role, m.wrapped_vault_key FROM vault_member m JOIN vault v ON v.id = m.vault_id
         WHERE m.account_id = ? ORDER BY v.created_at, v.id`,
    ).bind(accountId),
  ]);
  const a = acct!.results[0] as
    | { public_key: string | null; wrapped_private_key: string | null; public_key_v2: string | null; wrapped_private_key_v2: string | null }
    | undefined;
  if (!a) return null;
  return {
    public_key: a.public_key,
    wrapped_private_key: a.wrapped_private_key,
    public_key_v2: a.public_key_v2,
    wrapped_private_key_v2: a.wrapped_private_key_v2,
    vaults: members!.results,
  };
}

export function vaultRoutes(app: Hono<App>) {
  /** The caller's key pair (public + wrapped private) and every vault they belong to. */
  app.get("/api/vaults", requireSession, async (c) => {
    const body = await vaultsBody(c, c.get("session").accountId);
    return body ? c.json(body) : unauthorized(c);
  });

  /**
   * Stores the caller's X25519 key pair: the public key and the private key
   * wrapped by the personal vault key. Set once — a stolen session token cannot
   * replace the key that others will seal vault keys to.
   */
  app.put("/api/account/keys", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const pub = typeof b?.public_key === "string" && PUBLIC_KEY_RE.test(b.public_key) ? b.public_key : null;
    if (!pub || !isBlob(b?.wrapped_private_key, 256)) return c.json({ error: "invalid request" }, 400);
    const res = await c.env.DB.prepare(
      "UPDATE account SET public_key = ?, wrapped_private_key = ? WHERE id = ? AND public_key IS NULL AND wrapped_private_key IS NULL",
    )
      .bind(pub, b!.wrapped_private_key as string, s.accountId)
      .run();
    if (!res.meta.changes) return c.json({ error: "key pair already set" }, 409);
    await audit(c, s.accountId, "account_keys");
    return c.json({ ok: true }, 201);
  });

  /**
   * #1759: stores the caller's X-Wing key pair (PQ_SHARING.md §2.1): the 1,216-byte
   * public key and the 32-byte seed wrapped by the personal vault key. Set once,
   * like the v1 pair, and only after it (the device makes both at unlock; the v1
   * pair is still what old seals and contact codes use).
   */
  app.put("/api/account/keys/v2", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const pub = isPublicKeyV2(b?.public_key_v2) ? b.public_key_v2 : null;
    if (!pub || !isBlob(b?.wrapped_private_key_v2, 128)) return c.json({ error: "invalid request" }, 400);
    const res = await c.env.DB.prepare(
      `UPDATE account SET public_key_v2 = ?, wrapped_private_key_v2 = ?
       WHERE id = ? AND public_key IS NOT NULL AND public_key_v2 IS NULL AND wrapped_private_key_v2 IS NULL`,
    )
      .bind(pub, b!.wrapped_private_key_v2 as string, s.accountId)
      .run();
    if (!res.meta.changes) {
      const has = await c.env.DB.prepare("SELECT public_key FROM account WHERE id = ?").bind(s.accountId).first<{ public_key: string | null }>();
      if (!has?.public_key) return c.json({ error: "set up the account key pair first" }, 409);
      return c.json({ error: "key pair already set" }, 409);
    }
    await audit(c, s.accountId, "account_keys_v2");
    return c.json({ ok: true }, 201);
  });

  /** Creates a shared vault owned by the caller, with its key sealed to the caller's public key. */
  app.post("/api/vaults", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const id = typeof b?.vault_id === "string" && ID_RE.test(b.vault_id) ? b.vault_id : null;
    if (!id || !isSealed(b?.wrapped_vault_key)) return c.json({ error: "invalid request" }, 400);
    const has = await c.env.DB.prepare("SELECT public_key FROM account WHERE id = ?").bind(s.accountId).first<{ public_key: string | null }>();
    if (!has?.public_key) return c.json({ error: "set up the account key pair first" }, 409);
    const now = Date.now();
    // An id that is (or may become) an account id is refused, so a personal vault
    // and a shared vault can never share an id.
    const taken = await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE id = ?").bind(id).first();
    if (taken) return c.json({ error: "vault already exists" }, 409);
    const [, member] = await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO vault (id, kind, created_at) VALUES (?, 'shared', ?) ON CONFLICT DO NOTHING").bind(id, now),
      // Only into a vault this request just created: no members yet.
      c.env.DB.prepare(
        `INSERT INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at)
         SELECT ?1, ?2, 'owner', ?3, ?4
         WHERE EXISTS (SELECT 1 FROM vault WHERE id = ?1 AND kind = 'shared' AND created_at = ?4)
           AND NOT EXISTS (SELECT 1 FROM vault_member WHERE vault_id = ?1)`,
      ).bind(id, s.accountId, b!.wrapped_vault_key as string, now),
      // #1765: a vault made with a v2 seal is v1-off from the start
      c.env.DB.prepare(V1_OFF_SQL).bind(id),
    ]);
    if (!member!.meta.changes) return c.json({ error: "vault already exists" }, 409);
    await audit(c, s.accountId, "vault_create");
    return c.json({ vault_id: id, kind: "shared", role: "owner" }, 201);
  });
}
