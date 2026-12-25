// ---------- shared vault members (v0.8) ----------
// Members are added by the contact code they hand over out of band
// ("<account id>.<public key>"); the owner's device shows the key's fingerprint,
// seals the SVK to that key and sends only the sealed form. Removing a member
// rotates the SVK: the owner's device sends the new SVK sealed to every
// remaining member and every item key re-wrapped under it, and the server
// applies all of it in one transaction — or nothing, when the vault changed
// meanwhile (409, the client reloads and tries again).

import { type Hono } from "hono";
import { fromB64url, ID_RE, toB64url } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { edition } from "../edition.ts";
import { isBlob } from "../util.ts";
import { type App, audit, type C, idParam, json, requireSession, serviceKindOf, stepUp, tooFast } from "../http.ts";
import { isSealed, PUBLIC_KEY_RE, type Role, V1_OFF_SQL } from "./vaults.ts";

/** SHA-256 in base64url: what a v2 contact code carries (43 characters) */
const KEY_HASH_RE = /^[A-Za-z0-9_-]{43}$/;
/** Same label as core keys.ts VAULT_LABEL_V2.contact; test/keys-v2-server.test.ts checks they agree. */
const CONTACT_LABEL_V2 = "cap/v2/contact|";

/** SHA-256("cap/v2/contact|" ∥ X-Wing public key) in base64url, as core contactKeyHash. */
export async function contactKeyHashOf(publicKeyV2: string): Promise<string> {
  const label = new TextEncoder().encode(CONTACT_LABEL_V2);
  const pk = fromB64url(publicKeyV2);
  const buf = new Uint8Array(label.length + pk.length);
  buf.set(label);
  buf.set(pk, label.length);
  return toB64url(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)));
}

const ROLES: readonly Role[] = ["owner", "write", "read"];
const roleOf = (v: unknown): Role | null => (typeof v === "string" && (ROLES as readonly string[]).includes(v) ? (v as Role) : null);

/** The answer when a v1 seal for a person is sent to a v1-off vault (the client shows "ask them to update the app"). */
export const V1_OFF_ERROR = { error: "this vault takes only new (post-quantum) keys: the member must update the app", code: "v1_off" } as const;

/**
 * Whether these seals ([account, seal]) may go into the vault: always, unless the vault is v1-off and a
 * member would get a v1 seal (#1818: service accounts too — they have an X-Wing key since then).
 */
export async function v1SealRefused(c: C, vaultId: string, seals: [string, string][]): Promise<boolean> {
  const v1 = seals.filter(([, w]) => !w.startsWith("x2.")).map(([id]) => id);
  if (!v1.length) return false;
  const off = await c.env.DB.prepare("SELECT v1_off FROM vault WHERE id = ?").bind(vaultId).first<{ v1_off: number }>();
  if (!off?.v1_off) return false;
  return true;
}

/**
 * The same rule inside a rotation's batch (the vault could turn v1-off between the check and the write):
 * fails (malformed JSON aborts the batch) when the vault is v1-off and a member in ?2 gets a v1 seal.
 */
export const V1_OFF_GUARD = `SELECT CASE WHEN (SELECT v1_off FROM vault WHERE id = ?1) = 0 OR NOT EXISTS (
    SELECT 1 FROM json_each(?2) j WHERE substr(json_extract(j.value, '$.w'), 1, 3) <> 'x2.'
  ) THEN 1 ELSE json('v1 off') END AS ok`;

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
        `SELECT m.account_id, CASE WHEN a.service_owner IS NULL THEN a.email ELSE '' END AS email, a.public_key, a.public_key_v2, m.role, m.created_at, a.service_name
         FROM vault_member m JOIN account a ON a.id = m.account_id
         WHERE m.vault_id = ? ORDER BY m.created_at, m.account_id`,
      ).bind(vaultId),
      c.env.DB.prepare("SELECT kind, key_gen, v1_off FROM vault WHERE id = ?").bind(vaultId),
    ]);
    if (!me!.results.length) {
      await audit(c, s.accountId, "vault_denied");
      return c.json({ error: "vault not found" }, 404);
    }
    const vault = v!.results[0] as { kind: string; key_gen: number; v1_off: number };
    return c.json({ vault_id: vaultId, kind: vault.kind, key_gen: vault.key_gen, v1_off: !!vault.v1_off, members: rows!.results });
  });

  /**
   * The email of the account in a contact code, only when the code's public key
   * is that account's key: the owner sees who the code belongs to before sealing.
   */
  //
  // v1 codes carry the key (?public_key=). v2 codes (#1759, PQ_SHARING.md §2.3) carry its
  // hash (?key_hash=): the answer is the account's X-Wing key only when it hashes to that
  // value, so the server can hand out no other key; the device checks the hash again.
  app.get("/api/contacts/:id", requireSession, async (c) => {
    const id = idParam(c);
    const pub = c.req.query("public_key");
    const keyHash = c.req.query("key_hash");
    if (!id || (pub === undefined) === (keyHash === undefined)) return c.json({ error: "invalid request" }, 400);
    if (keyHash !== undefined) {
      if (!KEY_HASH_RE.test(keyHash)) return c.json({ error: "invalid request" }, 400);
      const a = await c.env.DB.prepare("SELECT email, public_key, public_key_v2 FROM account WHERE id = ? AND service_owner IS NULL")
        .bind(id)
        .first<{ email: string; public_key: string | null; public_key_v2: string | null }>();
      if (!a?.public_key_v2 || (await contactKeyHashOf(a.public_key_v2)) !== keyHash) return c.json({ error: "contact not found" }, 404);
      return c.json({ account_id: id, email: a.email, public_key: a.public_key, public_key_v2: a.public_key_v2 });
    }
    if (!PUBLIC_KEY_RE.test(pub!)) return c.json({ error: "invalid request" }, 400);
    const a = await c.env.DB.prepare("SELECT email, public_key FROM account WHERE id = ? AND service_owner IS NULL").bind(id).first<{ email: string; public_key: string | null }>();
    if (!a || a.public_key !== pub) return c.json({ error: "contact not found" }, 404);
    return c.json({ account_id: id, email: a.email, public_key: pub });
  });

  /** Owner: adds a member with the SVK sealed (on the owner's device) to the public key in their contact code. */
  app.post("/api/vaults/:id/members", requireSession, async (c) => {
    const s = c.get("session");
    if (await tooFast(c, "member", s.accountId, POLICY.humanBurstMax)) return c.json({ error: "too many requests" }, 429);
    const v = await sharedVaultOwned(c);
    if ("res" in v) return v.res;
    const up = await stepUp(c, "member_add");
    if (up) return up;
    const b = await json(c);
    const member = typeof b?.account_id === "string" && ID_RE.test(b.account_id) ? b.account_id : null;
    const pub = typeof b?.public_key === "string" && PUBLIC_KEY_RE.test(b.public_key) ? b.public_key : null;
    const role = roleOf(b?.role);
    const genRaw = b?.key_gen;
    if (!member || !pub || !role || !isSealed(b?.wrapped_vault_key) || typeof genRaw !== "number" || !Number.isInteger(genRaw)) {
      return c.json({ error: "invalid request" }, 400);
    }
    // As for emergency contacts: the code must name an account that holds exactly this key.
    const a = await c.env.DB.prepare("SELECT public_key, service_owner FROM account WHERE id = ?").bind(member).first<{ public_key: string | null; service_owner: string | null }>();
    if (!a || a.public_key !== pub) return c.json({ error: "contact not found" }, 404);
    // #1628: a machine key opens the one vault it was made for, read only
    if (a.service_owner !== null && (await serviceKindOf(c, member)) === "machine") return c.json({ error: "a machine key opens one vault, read only" }, 409);
    // a service account (v1.1) is added only by the account that made it, and never as an owner
    if (a.service_owner !== null && (a.service_owner !== s.accountId || role === "owner")) return c.json({ error: "contact not found" }, 404);
    const n = await c.env.DB.prepare(
      "SELECT COUNT(*) AS n, SUM(CASE WHEN a.service_owner IS NULL THEN 1 ELSE 0 END) AS people FROM vault_member m JOIN account a ON a.id = m.account_id WHERE m.vault_id = ?",
    )
      .bind(v.vaultId)
      .first<{ n: number; people: number | null }>();
    if ((n?.n ?? 0) >= POLICY.maxVaultMembers) return c.json({ error: "too many members" }, 409);
    // The edition's limit for the adding owner (none beyond POLICY in the open edition). Service accounts are not people.
    if (a.service_owner === null) {
      const over = await edition.overLimit(c.env.DB, c.get("cfg"), s.accountId, "sharedVaultMembers", n?.people ?? 0);
      if (over) return c.json(over, 402);
    }
    // #1765 / #1818: a v1-off vault takes no v1 seal, for a person or a service account
    const seal = b!.wrapped_vault_key as string;
    if (await v1SealRefused(c, v.vaultId, [[member, seal]])) return c.json(V1_OFF_ERROR, 409);
    // Sealed under the current key generation only: a key sealed just before a rotation would be stale.
    const [ins] = await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at)
         SELECT ?1, ?2, ?3, ?4, ?5 WHERE (SELECT key_gen FROM vault WHERE id = ?1) = ?6
           AND (substr(?4, 1, 3) = 'x2.' OR (SELECT v1_off FROM vault WHERE id = ?1) = 0)
         ON CONFLICT(vault_id, account_id) DO NOTHING`,
      ).bind(v.vaultId, member, role, seal, Date.now(), genRaw),
      c.env.DB.prepare(V1_OFF_SQL).bind(v.vaultId),
    ]);
    const res = ins!;
    if (!res.meta.changes) {
      if (await v1SealRefused(c, v.vaultId, [[member, seal]])) return c.json(V1_OFF_ERROR, 409);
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
    const up = await stepUp(c, "member_role");
    if (up) return up;
    const member = idParam(c, "account");
    const b = await json(c);
    const role = roleOf(b?.role);
    if (!member || !role) return c.json({ error: "invalid request" }, 400);
    // #1628: a machine key stays read only
    if (role !== "read" && (await serviceKindOf(c, member)) === "machine") return c.json({ error: "a machine key opens one vault, read only" }, 409);
    // #3101: a loan is read only for its whole length (cloud/routes/loans.ts): no role change while it is open
    const onLoan = await c.env.DB.prepare("SELECT 1 AS x FROM vault_loan WHERE vault_id = ? AND borrower_id = ? AND state = 'active'").bind(v.vaultId, member).first();
    if (onLoan) return c.json({ error: "the member is on a loan (read only until it ends)", code: "on_loan" }, 409);
    // The last owner cannot step down: someone must be able to manage the vault.
    const res = await c.env.DB.prepare(
      `UPDATE vault_member SET role = ?3 WHERE vault_id = ?1 AND account_id = ?2
         AND (?3 = 'owner' OR role <> 'owner' OR (SELECT COUNT(*) FROM vault_member WHERE vault_id = ?1 AND role = 'owner') > 1)
         AND (?3 <> 'owner' OR (SELECT service_owner FROM account WHERE id = ?2) IS NULL)
         AND NOT EXISTS (SELECT 1 FROM vault_loan WHERE vault_id = ?1 AND borrower_id = ?2 AND state = 'active')`,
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
    const up = await stepUp(c, "member_remove");
    if (up) return up;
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
    // #1765: no v1 seal for a person in a v1-off vault (checked again inside the batch)
    if (await v1SealRefused(c, v.vaultId, Object.entries(rot.members))) return c.json(V1_OFF_ERROR, 409);
    try {
      await c.env.DB.batch([
        guard,
        c.env.DB.prepare(V1_OFF_GUARD).bind(v.vaultId, sealed),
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
        // #3101: a rotation is what an ended loan asked for — clear the mark and stamp the loans it covers
        c.env.DB.prepare("UPDATE vault_loan SET rotated_at = ?2 WHERE vault_id = ?1 AND state IN ('returned', 'expired') AND rotated_at IS NULL").bind(v.vaultId, Date.now()),
        c.env.DB.prepare("UPDATE vault SET rotate_due = 0 WHERE id = ?").bind(v.vaultId),
        // 監査 T-09: earlier versions are wrapped under the old key, which the removed member holds: drop them
        c.env.DB.prepare("DELETE FROM item_history WHERE vault_id = ?").bind(v.vaultId),
        c.env.DB.prepare(V1_OFF_SQL).bind(v.vaultId),
      ]);
    } catch {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(v.vaultId).first<{ key_gen: number }>();
      return c.json({ error: "vault changed", key_gen: g?.key_gen ?? 0 }, 409);
    }
    await audit(c, s.accountId, "vault_member_remove");
    await audit(c, member, "vault_member_removed");
    return c.json({ vault_id: v.vaultId, removed: member, key_gen: rot.key_gen + 1 });
  });

  /**
   * Owner: rotates the vault key with nobody removed (audit T-60, PQ_SHARING.md §3.5 phase 2).
   * The owner's device seals the new key to every member — to the v2 (X-Wing) key pinned in the
   * vault's roster where there is one, to the pinned v1 key otherwise — and re-wraps every live
   * item's IK, and the server swaps it all at once or not at all, like a member removal. Items
   * written afterwards are no longer under a key that was ever sealed with X25519 alone.
   */
  app.post("/api/vaults/:id/rotate", requireSession, async (c) => {
    const s = c.get("session");
    const v = await sharedVaultOwned(c);
    if ("res" in v) return v.res;
    const up = await stepUp(c, "vault_rotate");
    if (up) return up;
    const rot = rotationOf(await json(c));
    if (!rot) return c.json({ error: "invalid request" }, 400);
    const sealed = JSON.stringify(Object.entries(rot.members).map(([id, w]) => ({ id, w })));
    const items = JSON.stringify(rot.items);
    const guard = c.env.DB.prepare(
      `SELECT CASE WHEN
           (SELECT key_gen FROM vault WHERE id = ?1) = ?2
       AND (SELECT COUNT(*) FROM vault_member WHERE vault_id = ?1) = json_array_length(?3)
       AND (SELECT COUNT(*) FROM vault_member m JOIN json_each(?3) j ON m.account_id = json_extract(j.value, '$.id')
            WHERE m.vault_id = ?1) = json_array_length(?3)
       AND (SELECT COUNT(*) FROM item WHERE vault_id = ?1 AND deleted_at IS NULL) = json_array_length(?4)
       AND (SELECT COUNT(*) FROM item i JOIN json_each(?4) j
              ON i.id = json_extract(j.value, '$.id') AND i.revision = json_extract(j.value, '$.revision')
            WHERE i.vault_id = ?1 AND i.deleted_at IS NULL) = json_array_length(?4)
       THEN 1 ELSE json('vault changed') END AS ok`,
    ).bind(v.vaultId, rot.key_gen, sealed, items);
    if (await v1SealRefused(c, v.vaultId, Object.entries(rot.members))) return c.json(V1_OFF_ERROR, 409);
    try {
      await c.env.DB.batch([
        guard,
        c.env.DB.prepare(V1_OFF_GUARD).bind(v.vaultId, sealed),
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
        // #3101: a rotation is what an ended loan asked for — clear the mark and stamp the loans it covers
        c.env.DB.prepare("UPDATE vault_loan SET rotated_at = ?2 WHERE vault_id = ?1 AND state IN ('returned', 'expired') AND rotated_at IS NULL").bind(v.vaultId, Date.now()),
        c.env.DB.prepare("UPDATE vault SET rotate_due = 0 WHERE id = ?").bind(v.vaultId),
        // earlier versions stay wrapped under the old key, which no device holds after this: drop them (T-09)
        c.env.DB.prepare("DELETE FROM item_history WHERE vault_id = ?").bind(v.vaultId),
        // #1765: once every person holds a v2 seal, the vault is v1-off for good
        c.env.DB.prepare(V1_OFF_SQL).bind(v.vaultId),
      ]);
    } catch {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(v.vaultId).first<{ key_gen: number }>();
      return c.json({ error: "vault changed", key_gen: g?.key_gen ?? 0 }, 409);
    }
    await audit(c, s.accountId, "vault_rotate");
    return c.json({ vault_id: v.vaultId, key_gen: rot.key_gen + 1 });
  });
}
