// ---------- recovery code (forgotten master password) ----------

import { type Hono } from "hono";
import { toB64url } from "@cap/core/encoding";
import { isKdfDowngrade, SALT_BYTES } from "@cap/core/params";
import { authHash, b64Bytes, constantTimeEqual, isBlob, normEmail } from "../util.ts";
import { type App, audit, type C, ipOf, isLimited, json, kdfOf, loginKeys, parseKdf, recordFailure } from "../http.ts";
import { clearCodes } from "../second.ts";

/** Checks RAK against recovery_auth_hash with the login rate limit. Returns the account or a response. */
async function checkRecovery(c: C, b: Record<string, unknown> | null) {
  const cfg = c.get("cfg");
  const email = normEmail(b?.email);
  const rak = b64Bytes(b?.rak, 32);
  if (!email || !rak) return { res: c.json({ error: "invalid request" }, 400) };
  const now = Date.now();
  const keys = await loginKeys(email, ipOf(c));
  if (await isLimited(c.env.DB, keys, now)) return { res: c.json({ error: "too many attempts" }, 429) };
  const row = await c.env.DB.prepare(
    "SELECT id, kdf_m, kdf_t, kdf_p, recovery_wrapped_vk, recovery_auth_hash FROM account WHERE email = ?",
  )
    .bind(email)
    .first<{ id: string; kdf_m: number; kdf_t: number; kdf_p: number; recovery_wrapped_vk: string | null; recovery_auth_hash: string | null }>();
  const given = await authHash(rak, cfg.pepper);
  const ok = constantTimeEqual(given, row?.recovery_auth_hash ?? "0".repeat(64)) && !!row?.recovery_auth_hash && !!row.recovery_wrapped_vk;
  if (!ok || !row) {
    await recordFailure(c.env.DB, keys, now);
    await audit(c, row?.id ?? null, "recovery_fail");
    return { res: c.json({ error: "invalid credentials" }, 401) };
  }
  return { row: { ...row, recovery_wrapped_vk: row.recovery_wrapped_vk! }, keys };
}

export function recoveryRoutes(app: Hono<App>) {
  app.post("/api/recovery/start", async (c) => {
    const r = await checkRecovery(c, await json(c));
    if (r.res) return r.res;
    return c.json({ account_id: r.row.id, recovery_wrapped_vk: r.row.recovery_wrapped_vk, kdf: kdfOf(r.row) });
  });

  app.post("/api/recovery/reset", async (c) => {
    const cfg = c.get("cfg");
    const b = await json(c);
    const newAk = b64Bytes(b?.new_ak, 32);
    const newSalt = b64Bytes(b?.new_salt, SALT_BYTES);
    const newKdf = parseKdf(b?.new_kdf);
    const newRak = b64Bytes(b?.new_recovery_auth, 32);
    if (!newAk || !newSalt || !newRak || !isBlob(b?.new_wrapped_vk, 128) || !isBlob(b?.new_recovery_wrapped_vk, 128)) {
      return c.json({ error: "invalid request" }, 400);
    }
    if (!newKdf) return c.json({ error: "KDF parameters out of range" }, 400);
    const r = await checkRecovery(c, b);
    if (r.res) return r.res;
    if (isKdfDowngrade(kdfOf(r.row), newKdf)) return c.json({ error: "KDF parameters may only be raised" }, 400);
    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE account SET kdf_m = ?, kdf_t = ?, kdf_p = ?, salt = ?, auth_hash = ?, wrapped_vk = ?,
           recovery_wrapped_vk = ?, recovery_auth_hash = ?, device_key = 0 WHERE id = ?`,
      ).bind(
        newKdf.m, newKdf.t, newKdf.p, toB64url(newSalt), await authHash(newAk, cfg.pepper), b!.new_wrapped_vk as string,
        b!.new_recovery_wrapped_vk as string, await authHash(newRak, cfg.pepper), r.row.id,
      ),
      // The old recovery code is now useless; sign out everywhere.
      c.env.DB.prepare("DELETE FROM session WHERE account_id = ?").bind(r.row.id),
      // The recovery code is the way back when a security key is lost: the keys go too.
      c.env.DB.prepare("DELETE FROM security_key WHERE account_id = ?").bind(r.row.id),
      // Audit T-11: passkeys and remote MCP tokens could still open the account (or read
      // aliases) for whoever took it over; the recovery is the owner taking it back.
      c.env.DB.prepare("DELETE FROM passkey WHERE account_id = ?").bind(r.row.id),
      c.env.DB.prepare("DELETE FROM mcp_token WHERE account_id = ?").bind(r.row.id),
      // ... and so do the authenticator app and its backup codes
      clearCodes(c, r.row.id),
      c.env.DB.prepare("DELETE FROM login_pending WHERE account_id = ?").bind(r.row.id),
      c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(r.keys[0]![0]),
    ]);
    await audit(c, r.row.id, "recovery_reset");
    return c.json({ ok: true });
  });
}
