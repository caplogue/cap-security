// ---------- service accounts (v1.1) ----------
// A token for the command line, the local MCP and CI, modelled on 1Password service
// accounts: its owner picks the shared vaults it may open (read or write) and how
// long it lives; it can be revoked at any time.
//
// The token is made on the owner's device (packages/core/src/service.ts). The server
// gets the service account's public key, the peppered hash of its auth key, and each
// vault key sealed to that public key. Nothing here opens a vault: the token's holder
// derives the private key on their own machine. #1818: since then the token also derives an X-Wing key
// (public_key_v2 here) and every vault key is sealed to it with v2 ("x2."), as for a person; in a v1-off
// vault a v1 seal is refused for a service account too (one made before #1818 must be made again). A service account is an account row
// (no password, no personal vault) and a member of its vaults, so revoking it — or
// taking a vault away — rotates the vault key like removing any member.
//
// A service account's session can only read and write items of its vaults
// (SERVICE_PATHS in src/http.ts); it cannot make vaults, add members or change any setting.

import { type Hono } from "hono";
import { ID_RE } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { b64Bytes, currentAuthHash, isBlob, matchesAuth } from "../util.ts";
import { withFirst } from "../first.ts";
import { type App, audit, claimAttempt, failAttempt, idParam, ipOf, json, loginKeys, newSession, requireSession, sessionKeyOf, stepUp, tooFast, tooManyAttempts } from "../http.ts";
import { needPassword } from "./seckeys.ts";
import { V1_OFF_ERROR } from "./members.ts";
import { isPublicKeyV2, isSealed, PUBLIC_KEY_RE, V1_OFF_SQL } from "./vaults.ts";

const DAY_MS = 24 * 60 * 60 * 1000;
export const serviceEmail = (id: string) => `sa.${id.toLowerCase()}@service.invalid`;

interface Grant {
  vault_id: string;
  role: "read" | "write";
  key_gen: number;
  wrapped_vault_key: string;
}

function grantsOf(v: unknown): Grant[] | null {
  if (!Array.isArray(v) || v.length < 1 || v.length > 50) return null;
  const seen = new Set<string>();
  const out: Grant[] = [];
  for (const g of v as Partial<Grant>[]) {
    if (!g || typeof g !== "object" || typeof g.vault_id !== "string" || !ID_RE.test(g.vault_id) || seen.has(g.vault_id)) return null;
    if ((g.role !== "read" && g.role !== "write") || typeof g.key_gen !== "number" || !Number.isInteger(g.key_gen) || !isSealed(g.wrapped_vault_key)) return null;
    seen.add(g.vault_id);
    out.push({ vault_id: g.vault_id, role: g.role, key_gen: g.key_gen, wrapped_vault_key: g.wrapped_vault_key as string });
  }
  return out;
}

/** The owner's sealed copy of the public key(s): X25519 (32 B) or, since #1818, X25519 ∥ X-Wing (1,248 B). */
const KEY_SEAL_MAX = 32 + 1216 + 1 + 12 + 16;

const nameOf = (raw: unknown) => (typeof raw === "string" ? raw.replace(/[\p{Cc}\p{Cf}]/gu, "").trim().slice(0, 64) : "");

export function serviceAccountRoutes(app: Hono<App>) {
  /** The caller's service accounts, with the vaults each may open. */
  app.get("/api/service-accounts", requireSession, async (c) => {
    const s = c.get("session");
    const grantsQ = c.env.DB.prepare(
      `SELECT m.account_id, m.vault_id, m.role FROM vault_member m JOIN account a ON a.id = m.account_id
       WHERE a.service_owner = ? ORDER BY m.created_at`,
    ).bind(s.accountId);
    const cols = `id, service_name AS name, public_key, service_key_seal AS key_seal, created_at, service_expires_at AS expires_at, service_last_used_at AS last_used_at,
      (public_key_v2 IS NOT NULL) AS pq`;
    const listQ = (more: string) => c.env.DB.prepare(`SELECT ${cols}${more} FROM account WHERE service_owner = ? ORDER BY created_at`).bind(s.accountId);
    let list: D1Result<Record<string, unknown>>, grants: D1Result<Record<string, unknown>>;
    try {
      [list, grants] = (await c.env.DB.batch<Record<string, unknown>>([listQ(", service_kind AS kind, service_last_ip AS last_used_ip"), grantsQ])) as [D1Result<Record<string, unknown>>, D1Result<Record<string, unknown>>];
    } catch (e) {
      // #1628: before migration 0054 there is no kind and no address yet
      if (!/no such column|has no column/i.test(String(e))) throw e;
      [list, grants] = (await c.env.DB.batch<Record<string, unknown>>([listQ(""), grantsQ])) as [D1Result<Record<string, unknown>>, D1Result<Record<string, unknown>>];
    }
    const by = new Map<string, { vault_id: string; role: string }[]>();
    for (const g of grants.results as { account_id: string; vault_id: string; role: string }[]) {
      by.set(g.account_id, [...(by.get(g.account_id) ?? []), { vault_id: g.vault_id, role: g.role }]);
    }
    return c.json({ service_accounts: (list.results as { id: string; pq: number }[]).map((r) => ({ ...r, pq: !!r.pq, vaults: by.get(r.id) ?? [] })) });
  });

  /**
   * Makes a service account. Asks for the owner's master password again (owner_ak). Every vault
   * given must be a shared vault the caller owns, sealed under its current key generation; all of
   * it is written in one batch or not at all.
   */
  app.post("/api/service-accounts", requireSession, async (c) => {
    const s = c.get("session");
    const cfg = c.get("cfg");
    if (await tooFast(c, "service_account", s.accountId, POLICY.humanBurstMax)) return c.json({ error: "too many requests" }, 429);
    const b = await json(c);
    const id = typeof b?.account_id === "string" && ID_RE.test(b.account_id) ? b.account_id : null;
    const name = nameOf(b?.name);
    const pub = typeof b?.public_key === "string" && PUBLIC_KEY_RE.test(b.public_key) ? b.public_key : null;
    const seal = isBlob(b?.key_seal, KEY_SEAL_MAX) ? (b!.key_seal as string) : null;
    // #1818: the X-Wing public key (optional: older apps make X25519-only service accounts)
    const pub2 = b?.public_key_v2 === undefined || b.public_key_v2 === null ? null : isPublicKeyV2(b.public_key_v2) ? (b.public_key_v2 as string) : undefined;
    const ak = b64Bytes(b?.ak, 32);
    const grants = grantsOf(b?.grants);
    const days: unknown = b?.days === undefined ? POLICY.serviceAccountDefaultDays : b.days;
    // #1628: a machine key opens exactly one vault, read only
    const kind = b?.kind === undefined || b.kind === null ? null : b.kind === "machine" ? "machine" : undefined;
    if (!id || !pub || !seal || !ak || !grants || kind === undefined || pub2 === undefined) return c.json({ error: "invalid request" }, 400);
    // an "x2." seal opens only with an X-Wing key: one without it on file would hold a vault key it cannot open
    if (!pub2 && grants.some((g) => g.wrapped_vault_key.startsWith("x2."))) return c.json({ error: "invalid request" }, 400);
    if (kind === "machine" && (grants.length !== 1 || grants[0]!.role !== "read")) return c.json({ error: "a machine key opens one vault, read only" }, 400);
    if (!name) return c.json({ error: "name required" }, 400);
    if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > POLICY.serviceAccountMaxDays)
      return c.json({ error: `days must be 1 to ${POLICY.serviceAccountMaxDays}` }, 400);
    const me = await c.env.DB.prepare("SELECT service_owner FROM account WHERE id = ?").bind(s.accountId).first<{ service_owner: string | null }>();
    if (!me || me.service_owner !== null) return c.json({ error: "not allowed for a service account" }, 403);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.owner_ak, 32), "service_account_create");
    if (bad) return bad;
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM account WHERE service_owner = ?").bind(s.accountId).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.maxServiceAccountsPerAccount) return c.json({ error: "too many service accounts" }, 429);

    // #1765 / #1818: a v1-off vault takes no v1 seal, for a service account either
    const v1 = grants.filter((g) => !g.wrapped_vault_key.startsWith("x2.")).map((g) => g.vault_id);
    if (v1.length) {
      const off = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM vault WHERE id IN (SELECT value FROM json_each(?)) AND v1_off = 1").bind(JSON.stringify(v1)).first<{ n: number }>();
      if ((off?.n ?? 0) > 0) return c.json(V1_OFF_ERROR, 409);
    }

    const now = Date.now();
    const expiresAt = now + days * DAY_MS;
    const all = JSON.stringify(grants.map((g) => ({ v: g.vault_id, g: g.key_gen, x: g.wrapped_vault_key.startsWith("x2.") ? 1 : 0 })));
    // json('x') is malformed JSON: evaluating it aborts the batch (nothing is written).
    const guard = c.env.DB.prepare(
      `SELECT CASE WHEN
         (SELECT COUNT(*) FROM json_each(?1) j
            JOIN vault v ON v.id = json_extract(j.value, '$.v') AND v.kind = 'shared' AND v.key_gen = json_extract(j.value, '$.g')
            JOIN vault_member m ON m.vault_id = v.id AND m.account_id = ?2 AND m.role = 'owner') = json_array_length(?1)
       AND (SELECT COUNT(*) FROM json_each(?1) j
            WHERE (SELECT COUNT(*) FROM vault_member m WHERE m.vault_id = json_extract(j.value, '$.v')) >= ?3) = 0
       AND (SELECT COUNT(*) FROM json_each(?1) j JOIN vault v ON v.id = json_extract(j.value, '$.v')
            WHERE v.v1_off = 1 AND json_extract(j.value, '$.x') = 0) = 0
       THEN 1 ELSE json('vault changed') END AS ok`,
    ).bind(all, s.accountId, POLICY.maxVaultMembers);
    try {
      await c.env.DB.batch([
        guard,
        c.env.DB.prepare(
          `INSERT INTO account (id, email, kdf_m, kdf_t, kdf_p, salt, auth_hash, pepper_ver, wrapped_vk, public_key, wrapped_private_key, created_at,
             email_verified_at, service_owner, service_name, service_key_seal, service_expires_at${pub2 ? ", public_key_v2" : ""}${kind ? ", service_kind" : ""})
           VALUES (?1, ?2, 0, 0, 0, '', ?3, ?4, '', ?5, '-', ?6, ?6, ?7, ?8, ?9, ?10${pub2 ? ", ?11" : ""}${kind ? (pub2 ? ", ?12" : ", ?11") : ""})`,
        ).bind(id, serviceEmail(id), await currentAuthHash(cfg, ak), cfg.pepperVer, pub, now, s.accountId, name, seal, expiresAt, ...(pub2 ? [pub2] : []), ...(kind ? [kind] : [])),
        ...grants.map((g) =>
          c.env.DB.prepare("INSERT INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at) VALUES (?, ?, ?, ?, ?)").bind(
            g.vault_id,
            id,
            g.role,
            g.wrapped_vault_key,
            now,
          ),
        ),
        // a service account with a v2 seal may complete an all-v2 vault
        ...grants.map((g) => c.env.DB.prepare(V1_OFF_SQL).bind(g.vault_id)),
      ]);
    } catch (e) {
      const msg = String(e);
      if (/malformed JSON|vault changed/i.test(msg)) return c.json({ error: "vault key changed" }, 409);
      if (/UNIQUE|PRIMARY KEY/i.test(msg)) return c.json({ error: "id taken" }, 409);
      // #1628: machine keys need migration 0054 on the database
      if (/no such column|has no column/i.test(msg)) return c.json({ error: "machine keys are not available on this server yet" }, 503);
      throw e;
    }
    await audit(c, s.accountId, kind === "machine" ? "machine_create" : "service_account_create");
    return c.json({ id, name, kind, pq: !!pub2, expires_at: expiresAt, vaults: grants.map((g) => ({ vault_id: g.vault_id, role: g.role })) }, 201);
  });

  /**
   * Deletes a service account (its owner only). Its sessions and memberships go with it. The owner's
   * device rotates the key of each vault first (removeVaultMember); vaults it still sits in here
   * are ones the owner no longer owns.
   */
  app.delete("/api/service-accounts/:id", requireSession, async (c) => {
    const s = c.get("session");
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid request" }, 400);
    const row = await c.env.DB.prepare("SELECT id FROM account WHERE id = ? AND service_owner = ?").bind(id, s.accountId).first();
    if (!row) return c.json({ error: "not found" }, 404);
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM session WHERE account_id = ?").bind(id),
      c.env.DB.prepare("DELETE FROM vault_member WHERE account_id = ?").bind(id),
      c.env.DB.prepare("UPDATE audit SET account_id = NULL WHERE account_id = ?").bind(id),
      c.env.DB.prepare("DELETE FROM account WHERE id = ? AND service_owner = ?").bind(id, s.accountId),
    ]);
    await audit(c, s.accountId, "service_account_delete");
    return c.json({ ok: true });
  });

  /** Renames a service account or changes how long it lives (from now). */
  app.patch("/api/service-accounts/:id", requireSession, async (c) => {
    const s = c.get("session");
    const up = await stepUp(c, "service_account_change");
    if (up) return up;
    const id = idParam(c);
    const b = await json(c);
    if (!id) return c.json({ error: "invalid request" }, 400);
    const name = b?.name === undefined ? null : nameOf(b.name);
    if (name === "") return c.json({ error: "name required" }, 400);
    const days: unknown = b?.days;
    if (days !== undefined && (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > POLICY.serviceAccountMaxDays))
      return c.json({ error: `days must be 1 to ${POLICY.serviceAccountMaxDays}` }, 400);
    const exp = typeof days === "number" ? Date.now() + days * DAY_MS : null;
    const res = await c.env.DB.prepare(
      "UPDATE account SET service_name = COALESCE(?1, service_name), service_expires_at = COALESCE(?2, service_expires_at) WHERE id = ?3 AND service_owner = ?4",
    )
      .bind(name, exp, id, s.accountId)
      .run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "service_account_update");
    return c.json({ ok: true, ...(exp ? { expires_at: exp } : {}) });
  });

  /** Signs a service account in with its token's auth key. No second step: the token is the credential. */
  app.post("/api/service-accounts/login", async (c) => {
    const cfg = c.get("cfg");
    const b = await json(c);
    const id = typeof b?.account_id === "string" && ID_RE.test(b.account_id) ? b.account_id : null;
    const ak = b64Bytes(b?.ak, 32);
    if (!id || !ak) return c.json({ error: "invalid request" }, 400);
    const sk = await sessionKeyOf(c);
    if (sk instanceof Response) return sk;
    const now = Date.now();
    const keys = await loginKeys(serviceEmail(id), ipOf(c));
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);
    const row = await c.env.DB.prepare(
      `SELECT a.id, a.auth_hash, a.pepper_ver, a.service_expires_at, a.disabled_at, o.id AS owner, o.disabled_at AS owner_disabled
       FROM account a LEFT JOIN account o ON o.id = a.service_owner WHERE a.id = ? AND a.service_owner IS NOT NULL`,
    )
      .bind(id)
      .first<{ id: string; auth_hash: string; pepper_ver: number; service_expires_at: number | null; disabled_at: number | null; owner: string | null; owner_disabled: number | null }>();
    const ok = (await matchesAuth(cfg, ak, row?.auth_hash, row?.pepper_ver)) && !!row;
    if (!ok || !row) {
      await failAttempt(c, keys, now);
      await audit(c, row?.id ?? null, "service_login_fail");
      return c.json({ error: "invalid credentials" }, 401);
    }
    if (row.service_expires_at !== null && row.service_expires_at <= now) {
      await audit(c, row.id, "service_login_expired");
      return c.json({ error: "service account expired" }, 401);
    }
    if (row.disabled_at !== null || !row.owner || row.owner_disabled !== null) {
      await audit(c, row.id, "service_login_disabled");
      return c.json({ error: "account disabled" }, 403);
    }
    if (row.pepper_ver < cfg.pepperVer) {
      await c.env.DB.prepare("UPDATE account SET auth_hash = ?, pepper_ver = ? WHERE id = ? AND auth_hash = ?").bind(await currentAuthHash(cfg, ak), cfg.pepperVer, row.id, row.auth_hash).run();
    }
    await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
    await c.env.DB.prepare("UPDATE account SET service_last_used_at = ?, service_last_ip = ? WHERE id = ?")
      .bind(now, ipOf(c), row.id)
      .run()
      // #1628: before migration 0054 there is no address column; the time is still kept
      .catch((e) => {
        if (!/no such column|has no column/i.test(String(e))) throw e;
        return c.env.DB.prepare("UPDATE account SET service_last_used_at = ? WHERE id = ?").bind(now, row.id).run();
      });
    await audit(c, row.id, "service_login");
    // #3352: with `include`, what it reads next comes in the same answer, by the rules of its kind (src/first.ts)
    return c.json(await withFirst(c, { ...(await newSession(c, row.id, now, sk)), account_id: row.id }, b?.include, { accountId: row.id, enrollOnly: false, service: true }));
  });
}
