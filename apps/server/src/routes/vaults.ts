// ---------- vaults (v0.6) ----------
// Items belong to a vault. Every account owns a personal vault whose id is the
// account id; shared vaults have a key sealed to each member's public key. The
// server checks membership on every read and write, and answers 404 for a vault
// the caller is not a member of (whether or not it exists).

import { type Hono } from "hono";
import { ID_RE } from "@cap/core/encoding";
import { isBlob } from "../util.ts";
import { emergencyGranted, type EmergencyRow } from "./emergency.ts";
import { type App, audit, type C, json, requireSession, unauthorized } from "../http.ts";

export type Role = "owner" | "write" | "read";
const WRITE_ROLES: readonly Role[] = ["owner", "write"];
/** X25519 public key, raw 32 bytes in base64url */
export const PUBLIC_KEY_RE = /^[A-Za-z0-9_-]{43}$/;
/** base64url(ephemeral public key) "." wrap(...) */
export const isSealed = (v: unknown): v is string =>
  typeof v === "string" && v.length <= 256 && /^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]+$/.test(v);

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
  const s = c.get("session");
  const role = await roleIn(c, vaultId, s.accountId);
  if (!role) {
    await audit(c, s.accountId, "vault_denied");
    return { res: c.json({ error: "vault not found" }, 404) };
  }
  if (write && !WRITE_ROLES.includes(role)) return { res: c.json({ error: "read-only member" }, 403) };
  return { vaultId };
}

export function vaultRoutes(app: Hono<App>) {
  /** The caller's key pair (public + wrapped private) and every vault they belong to. */
  app.get("/api/vaults", requireSession, async (c) => {
    const accountId = c.get("session").accountId;
    const [acct, members] = await c.env.DB.batch<Record<string, unknown>>([
      c.env.DB.prepare("SELECT public_key, wrapped_private_key FROM account WHERE id = ?").bind(accountId),
      c.env.DB.prepare(
        `SELECT v.id, v.kind, v.key_gen, m.role, m.wrapped_vault_key FROM vault_member m JOIN vault v ON v.id = m.vault_id
         WHERE m.account_id = ? ORDER BY v.created_at, v.id`,
      ).bind(accountId),
    ]);
    const a = acct!.results[0] as { public_key: string | null; wrapped_private_key: string | null } | undefined;
    if (!a) return unauthorized(c);
    return c.json({ public_key: a.public_key, wrapped_private_key: a.wrapped_private_key, vaults: members!.results });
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
    ]);
    if (!member!.meta.changes) return c.json({ error: "vault already exists" }, 409);
    await audit(c, s.accountId, "vault_create");
    return c.json({ vault_id: id, kind: "shared", role: "owner" }, 201);
  });
}
