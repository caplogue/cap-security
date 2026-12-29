// ---------- admin: invites ----------

import { type Hono } from "hono";
import { newId, toB64url, utf8 } from "@cap/core/encoding";
import { syncAliasRoutes } from "../aliases.ts";
import { fillStock, REQUEST_FILL_MAX, stockLevel } from "../aliasstock.ts";
import { POLICY } from "../config.ts";
import { randomToken, sha256Hex } from "../util.ts";
import { type App, audit, idParam, requireAdmin } from "../http.ts";
import { removeAccount } from "./account.ts";
import { twoPerson } from "../approval.ts";

export function inviteRoutes(app: Hono<App>) {
  app.post("/api/admin/invites", requireAdmin("invites"), async (c) => {
    const raw = await c.req.text();
    let b: Record<string, unknown> = {};
    if (raw.trim()) {
      try {
        const v = JSON.parse(raw);
        if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error("not an object");
        b = v as Record<string, unknown>;
      } catch {
        return c.json({ error: "invalid request" }, 400);
      }
    }
    const ttl = b.ttl_seconds;
    if (ttl !== undefined && !(Number.isSafeInteger(ttl) && (ttl as number) >= 1 && (ttl as number) <= POLICY.inviteMaxTtlSeconds)) {
      return c.json({ error: `ttl_seconds must be an integer from 1 to ${POLICY.inviteMaxTtlSeconds}` }, 400);
    }
    const note = b.note;
    if (note !== undefined && (typeof note !== "string" || note.length > 200)) {
      return c.json({ error: "note must be a string of at most 200 characters" }, 400);
    }

    const code = toB64url(randomToken()); // 256 bits from crypto.getRandomValues
    const id = newId();
    const now = Date.now();
    const expiresAt = now + ((ttl as number | undefined) ?? POLICY.inviteDefaultTtlSeconds) * 1000; // ASVS V6.4.1: never without an expiry
    // made_by: the name of the admin key (never its value), so a test- key deleting what its own invite made can be told apart
    await c.env.DB.prepare("INSERT INTO invite (id, code_hash, note, created_at, expires_at, made_by) VALUES (?, ?, ?, ?, ?, ?)")
      .bind(id, await sha256Hex(utf8(code)), (note as string | undefined) ?? null, now, expiresAt, (c.get("admin") as { name?: string } | undefined)?.name ?? null)
      .run();
    await audit(c, null, "invite_create");
    // The code is returned exactly once; only its SHA-256 is stored.
    return c.json({ id, code, note: note ?? null, created_at: now, expires_at: expiresAt }, 201);
  });

  app.get("/api/admin/invites", requireAdmin("invites"), async (c) => {
    const { results } = await c.env.DB.prepare(
      "SELECT id, note, created_at, expires_at, used_at, used_by FROM invite ORDER BY created_at DESC LIMIT 1000",
    ).all<{ id: string; note: string | null; created_at: number; expires_at: number | null; used_at: number | null; used_by: string | null }>();
    const now = Date.now();
    return c.json({
      invites: results.map((r) => ({
        ...r,
        // Codes made before V6.4.1 have no expires_at: they lapse inviteMaxTtlSeconds after creation.
        expires_at: r.expires_at ?? r.created_at + POLICY.inviteMaxTtlSeconds * 1000,
        status: r.used_at !== null ? "used" : (r.expires_at ?? r.created_at + POLICY.inviteMaxTtlSeconds * 1000) <= now ? "expired" : "unused",
      })),
    });
  });

  // Backfill per-alias Email Routing rules (see routing.ts). 404 when not configured.
  app.post("/api/admin/aliases/routes", requireAdmin("accounts"), async (c) => {
    const cfg = c.get("cfg");
    if (!cfg.aliasDomain || !cfg.aliasRouting) return c.json({ error: "not found" }, 404);
    const r = await syncAliasRoutes(c.env.DB, cfg.aliasRouting);
    await audit(c, null, "alias_routes_sync");
    return c.json(r, r.error ? 502 : 200);
  });

  // Fills the ready-made alias addresses now (src/aliasstock.ts) and says how many are kept.
  app.post("/api/admin/aliases/stock", requireAdmin("accounts"), async (c) => {
    const cfg = c.get("cfg");
    if (!cfg.aliasDomain || !cfg.aliasRouting) return c.json({ error: "not found" }, 404);
    // ?max= limits this call (default REQUEST_FILL_MAX: a request has about 30 s); the cron fills the rest.
    const q = Number(c.req.query("max"));
    const max = Number.isSafeInteger(q) && q >= 1 && q <= 200 ? q : REQUEST_FILL_MAX;
    const added = await fillStock(c.env.DB, cfg, fetch, max);
    const { have, target } = await stockLevel(c.env.DB);
    return c.json({ added, stock: have, target });
  });

  app.delete("/api/admin/invites/:id", requireAdmin("invites"), async (c) => {
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid invite id" }, 400);
    const res = await c.env.DB.prepare("DELETE FROM invite WHERE id = ? AND used_at IS NULL").bind(id).run();
    if (!res.meta.changes) return c.json({ error: "no unused invite with that id" }, 404);
    await audit(c, null, "invite_revoke");
    return c.json({ id, revoked: true });
  });

  // Removes an account and everything of it, as the holder can with POST /api/account/delete,
  // without their master password. Refused (409) in the same cases. Leaves one anonymous audit line.
  app.delete("/api/admin/accounts/:id", requireAdmin("accounts"), async (c) => {
    const id = idParam(c);
    if (!id) return c.json({ error: "invalid account id" }, 400);
    if (!(await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE id = ?").bind(id).first())) return c.json({ error: "not found" }, 404);
    return twoPerson(c, "account_delete", id, () => removeAccount(c, id, "admin_account_delete"));
  });
}
