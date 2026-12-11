// ---------- shared vault members (v0.8) ----------
// Members are added by the contact code they hand over out of band
// ("<account id>.<public key>"); the owner's device shows the key's fingerprint,
// seals the SVK to that key and sends only the sealed form. Removing a member
// rotates the SVK: the owner's device sends the new SVK sealed to every
// remaining member and every item key re-wrapped under it, and the server
// applies all of it in one transaction — or nothing, when the vault changed
// meanwhile (409, the client reloads and tries again).

import { type Hono } from "hono";
import { ID_RE } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { edition } from "../edition.ts";
import { isBlob } from "../util.ts";
import { type App, audit, type C, idParam, json, requireSession } from "../http.ts";
import { isSealed, PUBLIC_KEY_RE, type Role } from "./vaults.ts";

const ROLES: readonly Role[] = ["owner", "write", "read"];
const roleOf = (v: unknown): Role | null => (typeof v === "string" && (ROLES as readonly string[]).includes(v) ? (v as Role) : null);

/** The shared vault in :id, when the caller is an owner of it; otherwise a response. */
async function sharedVaultOwned(c: C): Promise<{ vaultId: string } | { res: Response }> {
  const vaultId = idParam(c);
  const s = c.get("session");
  if (!vaultId) return { res: c.json({ error: "invalid vault id" }, 400) };
  const r = await c.env.DB.prepare(
    "SELECT m.role, v.kind FROM vault_member m JOIN vault v ON v.id = m.vault_id WHERE m.vault_id = ? AND m.account_id = ?",
  )
    .bind(vaultId, s.accountId)
    .first<{ role: Role; kind: string }>();
  if (!r) {
    await audit(c, s.accountId, "vault_denied");
    return { res: c.json({ error: "vault not found" }, 404) };
  }
  if (r.kind !== "shared") return { res: c.json({ error: "only shared vaults have members" }, 400) };
  if (r.role !== "owner") return { res: c.json({ error: "only an owner can change members" }, 403) };
  return { vaultId };
}

interface Rotation {
  key_gen: number;
  members: Record<string, string>;
  items: { id: string; revision: number; wrapped_ik: string }[];
}

function rotationOf(v: unknown): Rotation | null {
  const r = v as Partial<Rotation> | null;
  if (!r || typeof r !== "object" || typeof r.key_gen !== "number" || !Number.isInteger(r.key_gen)) return null;
  if (!r.members || typeof r.members !== "object" || Array.isArray(r.members)) return null;
  const members = Object.entries(r.members);
  if (members.length > POLICY.maxVaultMembers || !members.every(([id, sealed]) => ID_RE.test(id) && isSealed(sealed))) return null;
  if (!Array.isArray(r.items) || r.items.length > POLICY.maxSharedVaultItems) return null;
  const seen = new Set<string>();
  for (const it of r.items) {
    if (!it || typeof it !== "object" || typeof it.id !== "string" || !ID_RE.test(it.id)) return null;
    if (typeof it.revision !== "number" || !Number.isInteger(it.revision) || !isBlob(it.wrapped_ik, 128)) return null;
    // one row per item: a repeated id would pass the "every live item" count with an item left out
    if (seen.has(it.id)) return null;
    seen.add(it.id);
  }
  return r as Rotation;
}

export function memberRoutes(app: Hono<App>) {
  /** Members of a shared vault, with their public keys (clients show fingerprints). Any member may list. */
  app.get("/api/vaults/:id/members", requireSession, async (c) => {
    const vaultId = idParam(c);
    const s = c.get("session");
    if (!vaultId) return c.json({ error: "invalid vault id" }, 400);
    const [me, rows, v] = await c.env.DB.batch<Record<string, unknown>>([
      c.env.DB.prepare("SELECT role FROM vault_member WHERE vault_id = ? AND account_id = ?").bind(vaultId, s.accountId),
      c.env.DB.prepare(
        `SELECT m.account_id, a.email, a.public_key, m.role, m.created_at FROM vault_member m JOIN account a ON a.id = m.account_id
         WHERE m.vault_id = ? ORDER BY m.created_at, m.account_id`,
      ).bind(vaultId),
      c.env.DB.prepare("SELECT kind, key_gen FROM vault WHERE id = ?").bind(vaultId),
    ]);
    if (!me!.results.length) {
      await audit(c, s.accountId, "vault_denied");
      return c.json({ error: "vault not found" }, 404);
    }
    const vault = v!.results[0] as { kind: string; key_gen: number };
    return c.json({ vault_id: vaultId, kind: vault.kind, key_gen: vault.key_gen, members: rows!.results });
  });

  /**
   * The email of the account in a contact code, only when the code's public key
   * is that account's key: the owner sees who the code belongs to before sealing.
   */
  app.get("/api/contacts/:id", requireSession, async (c) => {
    const id = idParam(c);
    const pub = c.req.query("public_key") ?? "";
    if (!id || !PUBLIC_KEY_RE.test(pub)) return c.json({ error: "invalid request" }, 400);
    const a = await c.env.DB.prepare("SELECT email, public_key FROM account WHERE id = ?").bind(id).first<{ email: string; public_key: string | null }>();
    if (!a || a.public_key !== pub) return c.json({ error: "contact not found" }, 404);
    return c.json({ account_id: id, email: a.email, public_key: pub });
  });

  /** Owner: adds a member with the SVK sealed (on the owner's device) to the public key in their contact code. */
  app.post("/api/vaults/:id/members", requireSession, async (c) => {
    const s = c.get("session");
    const v = await sharedVaultOwned(c);
    if ("res" in v) return v.res;
    const b = await json(c);
    const member = typeof b?.account_id === "string" && ID_RE.test(b.account_id) ? b.account_id : null;
    const pub = typeof b?.public_key === "string" && PUBLIC_KEY_RE.test(b.public_key) ? b.public_key : null;
    const role = roleOf(b?.role);
    const genRaw = b?.key_gen;
    if (!member || !pub || !role || !isSealed(b?.wrapped_vault_key) || typeof genRaw !== "number" || !Number.isInteger(genRaw)) {
      return c.json({ error: "invalid request" }, 400);
    }
    // As for emergency contacts: the code must name an account that holds exactly this key.
    const a = await c.env.DB.prepare("SELECT public_key FROM account WHERE id = ?").bind(member).first<{ public_key: string | null }>();
    if (!a || a.public_key !== pub) return c.json({ error: "contact not found" }, 404);
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM vault_member WHERE vault_id = ?").bind(v.vaultId).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.maxVaultMembers) return c.json({ error: "too many members" }, 409);
    // The edition's limit for the adding owner (none beyond POLICY in the open edition).
    const over = await edition.overLimit(c.env.DB, c.get("cfg"), s.accountId, "sharedVaultMembers", n?.n ?? 0);
    if (over) return c.json(over, 402);
    // Sealed under the current key generation only: a key sealed just before a rotation would be stale.
    const res = await c.env.DB.prepare(
      `INSERT INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5 WHERE (SELECT key_gen FROM vault WHERE id = ?1) = ?6
       ON CONFLICT(vault_id, account_id) DO NOTHING`,
    )
      .bind(v.vaultId, member, role, b!.wrapped_vault_key as string, Date.now(), genRaw)
      .run();
    if (!res.meta.changes) {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(v.vaultId).first<{ key_gen: number }>();
      if ((g?.key_gen ?? 0) !== genRaw) return c.json({ error: "vault key changed", key_gen: g?.key_gen ?? 0 }, 409);
      return c.json({ error: "already a member" }, 409);
    }
    await audit(c, s.accountId, "vault_member_add");
    await audit(c, member, "vault_member_added");
    return c.json({ vault_id: v.vaultId, account_id: member, role }, 201);
  });

  /** Owner: changes a member's role (no key change: every member already holds the SVK). */
  app.patch("/api/vaults/:id/members/:account", requireSession, async (c) => {
    const s = c.get("session");
    const v = await sharedVaultOwned(c);
    if ("res" in v) return v.res;
    const member = idParam(c, "account");
    const b = await json(c);
    const role = roleOf(b?.role);
    if (!member || !role) return c.json({ error: "invalid request" }, 400);
    // The last owner cannot step down: someone must be able to manage the vault.
    const res = await c.env.DB.prepare(
      `UPDATE vault_member SET role = ?3 WHERE vault_id = ?1 AND account_id = ?2
         AND (?3 = 'owner' OR role <> 'owner' OR (SELECT COUNT(*) FROM vault_member WHERE vault_id = ?1 AND role = 'owner') > 1)`,
    )
      .bind(v.vaultId, member, role)
      .run();
    if (!res.meta.changes) return c.json({ error: "not a member, or the last owner" }, 409);
    await audit(c, s.accountId, "vault_member_role");
    return c.json({ vault_id: v.vaultId, account_id: member, role });
  });

  /**
   * Owner: removes a member and rotates the vault key in the same transaction.
   * The body carries the new SVK sealed to every remaining member and every live
   * item's IK re-wrapped under it. The first statement checks that the request
   * covers exactly the vault as it is now (key generation, remaining members,
   * live items and their revisions); otherwise it raises an error, D1 rolls the
   * whole batch back, and the client gets 409 to reload and try again.
   */
  app.delete("/api/vaults/:id/members/:account", requireSession, async (c) => {
    const s = c.get("session");
    const v = await sharedVaultOwned(c);
    if ("res" in v) return v.res;
    const member = idParam(c, "account");
    if (!member) return c.json({ error: "invalid request" }, 400);
    if (member === s.accountId) return c.json({ error: "an owner cannot remove themselves" }, 400);
    const rot = rotationOf(await json(c));
    if (!rot) return c.json({ error: "invalid request: removing a member needs a key rotation" }, 400);
    if (member in rot.members) return c.json({ error: "the removed member must not get the new key" }, 400);
    const sealed = JSON.stringify(Object.entries(rot.members).map(([id, w]) => ({ id, w })));
    const items = JSON.stringify(rot.items);
    // json('x') is malformed JSON: evaluating it aborts the batch.
    const guard = c.env.DB.prepare(
      `SELECT CASE WHEN
           (SELECT key_gen FROM vault WHERE id = ?1) = ?2
       AND EXISTS (SELECT 1 FROM vault_member WHERE vault_id = ?1 AND account_id = ?3)
       AND (SELECT COUNT(*) FROM vault_member WHERE vault_id = ?1 AND account_id <> ?3) = json_array_length(?4)
       AND (SELECT COUNT(*) FROM vault_member m JOIN json_each(?4) j ON m.account_id = json_extract(j.value, '$.id')
            WHERE m.vault_id = ?1 AND m.account_id <> ?3) = json_array_length(?4)
       AND (SELECT COUNT(*) FROM item WHERE vault_id = ?1 AND deleted_at IS NULL) = json_array_length(?5)
       AND (SELECT COUNT(*) FROM item i JOIN json_each(?5) j
              ON i.id = json_extract(j.value, '$.id') AND i.revision = json_extract(j.value, '$.revision')
            WHERE i.vault_id = ?1 AND i.deleted_at IS NULL) = json_array_length(?5)
       THEN 1 ELSE json('vault changed') END AS ok`,
    ).bind(v.vaultId, rot.key_gen, member, sealed, items);
    try {
      await c.env.DB.batch([
        guard,
        c.env.DB.prepare("DELETE FROM vault_member WHERE vault_id = ? AND account_id = ?").bind(v.vaultId, member),
        c.env.DB.prepare(
          `UPDATE vault_member SET wrapped_vault_key =
             (SELECT json_extract(j.value, '$.w') FROM json_each(?2) j WHERE json_extract(j.value, '$.id') = vault_member.account_id)
           WHERE vault_id = ?1`,
        ).bind(v.vaultId, sealed),
        c.env.DB.prepare(
          `UPDATE item SET wrapped_ik =
             (SELECT json_extract(j.value, '$.wrapped_ik') FROM json_each(?2) j WHERE json_extract(j.value, '$.id') = item.id)
           WHERE vault_id = ?1 AND deleted_at IS NULL`,
        ).bind(v.vaultId, items),
        c.env.DB.prepare("UPDATE vault SET key_gen = key_gen + 1 WHERE id = ?").bind(v.vaultId),
        // 監査 T-09: earlier versions are wrapped under the old key, which the removed member holds: drop them
        c.env.DB.prepare("DELETE FROM item_history WHERE vault_id = ?").bind(v.vaultId),
      ]);
    } catch {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(v.vaultId).first<{ key_gen: number }>();
      return c.json({ error: "vault changed", key_gen: g?.key_gen ?? 0 }, 409);
    }
    await audit(c, s.accountId, "vault_member_remove");
    await audit(c, member, "vault_member_removed");
    return c.json({ vault_id: v.vaultId, removed: member, key_gen: rot.key_gen + 1 });
  });
}
