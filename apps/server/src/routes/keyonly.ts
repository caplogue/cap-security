// ---------- key-only mode (#1656) ----------
// The account's vault key wrapped by the master password (account.wrapped_vk) is emptied, so the password
// alone opens nothing — not even for someone holding a copy of the server's data, who could otherwise try
// passwords offline. What still opens the vault: a passkey whose PRF wraps the vault key (passkey.wrapped_vk:
// in practice two security keys, kind 'security_key') or the paper recovery code (recovery_wrapped_vk).
//
// Turning it on asks for the master password (ak) AND the recovery code (rak: proof it is written down),
// with two or more security keys registered. While it is on:
//   - /api/login, the end of a second step and /api/session/renew answer 403 { error: KEY_ONLY_ERROR, key_only: true }
//   - a password change replaces auth_hash only (no new wrapped_vk); the device key cannot be turned on
//   - removing a security key that would leave fewer than two is 409 (add the new key first, then remove the old)
//   - a recovery-code reset ends it (src/routes/recovery.ts) and mails the owner
// Turning it off: the unlocked device wraps the vault key under the password's KEK again and sends it.

import { type Hono } from "hono";
import { notifyAccount } from "../notify.ts";
import { b64Bytes, isBlob, matchesAuth } from "../util.ts";
import { type App, audit, type C, claimAttempt, failAttempt, ipOf, json, loginKeys, requireSession, tooManyAttempts, unauthorized } from "../http.ts";
import { needPassword } from "./seckeys.ts";

/** The error text every client shows as is (CLI, extension, MCP print the message). */
export const KEY_ONLY_ERROR = "this account opens only with a security key or the recovery code";

/** Security keys needed before key-only mode can be turned on, and kept while it is on. */
export const KEY_ONLY_MIN_KEYS = 2;

export const keyOnlyRefusal = (c: C) => c.json({ error: KEY_ONLY_ERROR, key_only: true }, 403);

export async function isKeyOnly(c: C, accountId: string): Promise<boolean> {
  const r = await c.env.DB.prepare("SELECT key_only FROM account WHERE id = ?").bind(accountId).first<{ key_only: number }>();
  return r?.key_only === 1;
}

export function keyOnlyRoutes(app: Hono<App>) {
  app.post("/api/account/key-only", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.ak, 32), "key_only_on");
    if (bad) return bad;
    const rak = b64Bytes(b?.rak, 32);
    if (!rak) return c.json({ error: "invalid request" }, 400);
    const row = await c.env.DB.prepare(
      `SELECT a.email, a.key_only, a.recovery_wrapped_vk, a.recovery_auth_hash, a.recovery_pepper_ver,
         (SELECT COUNT(*) FROM passkey p WHERE p.account_id = a.id AND p.kind = 'security_key') AS keys
       FROM account a WHERE a.id = ?`,
    )
      .bind(s.accountId)
      .first<{ email: string; key_only: number; recovery_wrapped_vk: string | null; recovery_auth_hash: string | null; recovery_pepper_ver: number; keys: number }>();
    if (!row) return unauthorized(c);
    // the recovery code is checked like a sign-in (same limit), so a stolen session cannot guess it faster
    const now = Date.now();
    const keys = await loginKeys(row.email, ipOf(c));
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);
    const codeOk = !!row.recovery_auth_hash && !!row.recovery_wrapped_vk && (await matchesAuth(c.get("cfg"), rak, row.recovery_auth_hash, row.recovery_pepper_ver));
    if (!codeOk) {
      await failAttempt(c, keys, now);
      await audit(c, s.accountId, "key_only_on_fail");
      return c.json({ error: row.recovery_wrapped_vk ? "invalid recovery code" : "no recovery code" }, row.recovery_wrapped_vk ? 403 : 409);
    }
    if (row.keys < KEY_ONLY_MIN_KEYS) {
      return c.json({ error: `add ${KEY_ONLY_MIN_KEYS} security keys first`, security_keys: row.keys, needed: KEY_ONLY_MIN_KEYS }, 409);
    }
    if (row.key_only) return c.json({ ok: true, key_only: true });
    // The count is checked again in the same statement, so a key removed meanwhile cannot slip through.
    const res = await c.env.DB.prepare(
      `UPDATE account SET key_only = 1, wrapped_vk = '' WHERE id = ?1 AND key_only = 0 AND recovery_wrapped_vk IS NOT NULL
         AND (SELECT COUNT(*) FROM passkey WHERE account_id = ?1 AND kind = 'security_key') >= ?2`,
    )
      .bind(s.accountId, KEY_ONLY_MIN_KEYS)
      .run();
    if (!res.meta.changes) return c.json({ error: "account changed, try again" }, 409);
    await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
    await audit(c, s.accountId, "key_only_on");
    await notifyAccount(c, s.accountId, "key_only_on");
    return c.json({ ok: true, key_only: true });
  });

  app.post("/api/account/key-only/off", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.ak, 32), "key_only_off");
    if (bad) return bad;
    // the device wrapped the vault key it holds (unlocked with a key) under the master password's KEK again
    if (!isBlob(b?.wrapped_vk, 128)) return c.json({ error: "invalid request" }, 400);
    const res = await c.env.DB.prepare("UPDATE account SET key_only = 0, wrapped_vk = ? WHERE id = ? AND key_only = 1").bind(b!.wrapped_vk as string, s.accountId).run();
    if (!res.meta.changes) return c.json({ ok: true, key_only: false });
    await audit(c, s.accountId, "key_only_off");
    await notifyAccount(c, s.accountId, "key_only_off");
    return c.json({ ok: true, key_only: false });
  });
}

/** Whether removing this passkey would leave a key-only account with fewer security keys than it needs. */
export async function wouldBreakKeyOnly(c: C, accountId: string, credentialId: string): Promise<boolean> {
  const r = await c.env.DB.prepare(
    `SELECT a.key_only, p.kind, (SELECT COUNT(*) FROM passkey q WHERE q.account_id = a.id AND q.kind = 'security_key') AS keys
     FROM account a LEFT JOIN passkey p ON p.account_id = a.id AND p.credential_id = ?2 WHERE a.id = ?1`,
  )
    .bind(accountId, credentialId)
    .first<{ key_only: number; kind: string | null; keys: number }>();
  return !!r && r.key_only === 1 && r.kind === "security_key" && r.keys - 1 < KEY_ONLY_MIN_KEYS;
}

