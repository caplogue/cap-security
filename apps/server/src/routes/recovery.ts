// ---------- recovery code (forgotten master password) ----------

import { type Hono } from "hono";
import { ID_RE, toB64url, utf8 } from "@cap/core/encoding";
import { isKdfDowngrade, SALT_BYTES } from "@cap/core/params";
import { loadConfig, POLICY } from "../config.ts";
import { escHtml, msg, page } from "../destcheck.ts";
import { sendNotice } from "../emailcheck.ts";
import { b64Bytes, constantTimeEqual, currentAuthHash, isBlob, matchesAuth, normEmail, randomToken, sha256Hex } from "../util.ts";
import { type App, audit, type C, claimAttempt, failAttempt, ipOf, json, kdfOf, loginKeys, parseKdf, requireSession, tooManyAttempts, unauthorized } from "../http.ts";
import { checkTotp, clearCodes, codeKinds, useBackup } from "../second.ts";
import { notifyAccount } from "../notify.ts";
import { keySignatureOk, keyStepOptions, kindsOf } from "./seckeys.ts";

/** The page the hold mail links to: a button (a form POST), so a mail scanner following links cancels nothing. */
export const CANCEL_RECOVERY_PATH = "/cancel-recovery";

const tokenOk = (v: unknown): v is string => typeof v === "string" && v.length <= 64 && /^[A-Za-z0-9_-]+$/.test(v);

/** ASVS V6.4.3: an authenticator app or a security key makes the recovery code alone not enough. */
async function needsSecond(c: C, id: string): Promise<boolean> {
  const r = await c.env.DB.prepare(
    "SELECT (SELECT totp_enc IS NOT NULL FROM account WHERE id = ?1) AS t, EXISTS (SELECT 1 FROM security_key WHERE account_id = ?1) AS k",
  )
    .bind(id)
    .first<{ t: number | null; k: number }>();
  return !!r?.t || !!r?.k;
}

async function grantOk(c: C, id: string, v: unknown): Promise<boolean> {
  if (!tokenOk(v)) return false;
  const r = await c.env.DB.prepare("SELECT grant_hash, grant_expires FROM recovery_hold WHERE account_id = ?")
    .bind(id)
    .first<{ grant_hash: string | null; grant_expires: number | null }>();
  return !!r?.grant_hash && (r.grant_expires ?? 0) > Date.now() && constantTimeEqual(r.grant_hash, await sha256Hex(utf8(v)));
}

async function newGrant(c: C, id: string): Promise<string> {
  const g = toB64url(randomToken());
  await c.env.DB.prepare(
    `INSERT INTO recovery_hold (account_id, grant_hash, grant_expires) VALUES (?1, ?2, ?3)
     ON CONFLICT(account_id) DO UPDATE SET grant_hash = excluded.grant_hash, grant_expires = excluded.grant_expires`,
  )
    .bind(id, await sha256Hex(utf8(g)), Date.now() + POLICY.recoveryGrantMs)
    .run();
  return g;
}

/** Mails the account's own address that a recovery without the second step was asked for, with a link to cancel it. */
async function mailHold(c: C, id: string, token: string, readyAt: number): Promise<void> {
  const cfg = c.get("cfg");
  const row = await c.env.DB.prepare("SELECT email FROM account WHERE id = ?").bind(id).first<{ email: string }>();
  if (!row || (!cfg.relay && !cfg.mail)) return;
  const link = `${new URL(cfg.publicOrigin || c.req.url).origin}${CANCEL_RECOVERY_PATH}?t=${token}`;
  const utc = new Date(readyAt).toISOString().replace("T", " ").slice(0, 16) + " UTC";
  const jst = new Date(readyAt + 9 * 3600_000).toISOString().replace("T", " ").slice(0, 16) + " JST";
  const ok = await sendNotice(
    c.env,
    cfg,
    row.email,
    `${cfg.appName}: account recovery without two-step sign-in was requested / 2 段階目なしのアカウント復旧が申し込まれました`,
    [
      "Someone entered your recovery code and asked to reset your master password without your authenticator app or security key.",
      `This can happen only after ${utc}. Until then nothing changes.`,
      `Address: ${ipOf(c)}`,
      "",
      "If this was you, there is nothing to do. If it was not, your recovery code is known to someone else:",
      "cancel with the link below, then sign in and make a new recovery code.",
      link,
      "",
      "----",
      "",
      "どなたかがあなたの回復コードを入力し、認証アプリやセキュリティキーなしでマスターパスワードの再設定を申し込みました。",
      `再設定ができるのは ${jst} 以降です。それまでは何も変わりません。`,
      `IP：${ipOf(c)}`,
      "",
      "ご自身の操作なら、何もする必要はありません。覚えがなければ回復コードが他人に知られています。",
      "下のリンクから取り消し、サインインして回復コードを作り直してください。",
      link,
      "",
    ].join("\n"),
  );
  if (!ok) await audit(c, id, "notice_fail");
}

/**
 * ASVS V6.4.3 after a right recovery code. No second step on the account: nothing more. Otherwise a grant
 * from an earlier step of this recovery, or (on /start only) a code from the authenticator app or a backup
 * code, or the end of a hold the person asked for with `hold: true`. Anything else is 403 with what the
 * account has, so the device can ask for it.
 */
async function secondGate(
  c: C,
  r: { row: { id: string }; keys: [string, number][] },
  b: Record<string, unknown> | null,
  start: boolean,
): Promise<{ grant: string | null; res?: undefined } | { res: Response }> {
  const id = r.row.id;
  if (!(await needsSecond(c, id))) return { grant: null };
  if (await grantOk(c, id, b?.grant)) return { grant: b!.grant as string };
  if (!start) return { res: c.json({ error: "second factor required" }, 403) };
  const now = Date.now();
  if (b?.totp != null || b?.backup_code != null) {
    const ok = b.totp != null ? await checkTotp(c, id, b.totp) : await useBackup(c, id, b.backup_code);
    if (!ok) {
      await failAttempt(c, r.keys, now);
      await audit(c, id, "recovery_second_fail");
      return { res: c.json({ error: "invalid second factor" }, 401) };
    }
    await audit(c, id, "recovery_second_ok");
    return { grant: await newGrant(c, id) };
  }
  const hold = await c.env.DB.prepare("SELECT ready_at FROM recovery_hold WHERE account_id = ?").bind(id).first<{ ready_at: number | null }>();
  let readyAt = hold?.ready_at ?? null;
  if (readyAt !== null && now >= readyAt + POLICY.recoveryHoldOpenMs) readyAt = null; // the open window passed: a new hold
  if (readyAt !== null && readyAt <= now) {
    await audit(c, id, "recovery_hold_ended");
    return { grant: await newGrant(c, id) };
  }
  if (readyAt === null && b?.hold === true) {
    readyAt = now + POLICY.recoveryHoldMs;
    const token = toB64url(randomToken());
    await c.env.DB.prepare(
      `INSERT INTO recovery_hold (account_id, requested_at, ready_at, cancel_hash) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(account_id) DO UPDATE SET requested_at = excluded.requested_at, ready_at = excluded.ready_at,
         cancel_hash = excluded.cancel_hash, grant_hash = NULL, grant_expires = NULL`,
    )
      .bind(id, now, readyAt, await sha256Hex(utf8(token)))
      .run();
    await audit(c, id, "recovery_hold");
    await mailHold(c, id, token, readyAt);
  }
  const kinds = await codeKinds(c, id);
  return { res: c.json({ error: "second factor required", totp: kinds.totp, backup: kinds.backup > 0, hold_ready_at: readyAt }, 403) };
}

/** Checks RAK against recovery_auth_hash with the login rate limit. Returns the account or a response. */
async function checkRecovery(c: C, b: Record<string, unknown> | null) {
  const cfg = c.get("cfg");
  const email = normEmail(b?.email);
  const rak = b64Bytes(b?.rak, 32);
  if (!email || !rak) return { res: c.json({ error: "invalid request" }, 400) };
  const now = Date.now();
  const keys = await loginKeys(email, ipOf(c));
  const wait = await claimAttempt(c, keys, now);
  if (wait) return { res: c.json({ error: "too many attempts", retry_after: wait }, 429, { "retry-after": String(wait) }) };
  const row = await c.env.DB.prepare(
    "SELECT id, kdf_m, kdf_t, kdf_p, recovery_wrapped_vk, recovery_auth_hash, recovery_pepper_ver, email_verified_at, key_only FROM account WHERE email = ?",
  )
    .bind(email)
    .first<{ id: string; kdf_m: number; kdf_t: number; kdf_p: number; recovery_wrapped_vk: string | null; recovery_auth_hash: string | null; recovery_pepper_ver: number; email_verified_at: number | null; key_only: number }>();
  // 監査 T-08 (#1547): an address not yet proven (EMAIL_VERIFY=1) gets the wrong code's answer, as at sign-in
  const proven = !cfg.verifyEmail || row?.email_verified_at != null;
  const ok = (await matchesAuth(cfg, rak, row?.recovery_auth_hash, row?.recovery_pepper_ver)) && !!row?.recovery_auth_hash && !!row.recovery_wrapped_vk && proven;
  if (!ok || !row) {
    await failAttempt(c, keys, now);
    await audit(c, row?.id ?? null, "recovery_fail");
    return { res: c.json({ error: "invalid credentials" }, 401) };
  }
  // 監査 T-15: the recovery code is right, so move its stored hash to the newest pepper (as a sign-in does for auth_hash).
  if (row.recovery_pepper_ver < cfg.pepperVer) {
    await c.env.DB.prepare("UPDATE account SET recovery_auth_hash = ?, recovery_pepper_ver = ? WHERE id = ? AND recovery_auth_hash = ? AND recovery_pepper_ver = ?")
      .bind(await currentAuthHash(cfg, rak), cfg.pepperVer, row.id, row.recovery_auth_hash, row.recovery_pepper_ver)
      .run();
  }
  return { row: { ...row, recovery_wrapped_vk: row.recovery_wrapped_vk! }, keys };
}

/** Re-wrapped item keys sent with a reset (or staged ahead of it): one row per item. */
type Rewrapped = { id: string; revision: number; wrapped_ik: string }[];

function rewrappedOf(v: unknown): Rewrapped | null {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > POLICY.recoveryChunkItems) return null;
  const seen = new Set<string>();
  for (const it of v as Record<string, unknown>[]) {
    if (!it || typeof it !== "object" || typeof it.id !== "string" || !ID_RE.test(it.id)) return null;
    if (typeof it.revision !== "number" || !Number.isInteger(it.revision) || !isBlob(it.wrapped_ik, 128)) return null;
    if (seen.has(it.id)) return null;
    seen.add(it.id);
  }
  return v as Rewrapped;
}

const keyGenOf = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);

/** The manifest the client signed under the new VK (optional), as PUT /api/manifest takes it. */
function manifestOf(v: unknown): { seq: number; key_gen: number; hash: string; mac: string } | null | undefined {
  if (v === undefined || v === null) return undefined;
  const m = v as Record<string, unknown>;
  if (!m || typeof m !== "object") return null;
  if (!Number.isSafeInteger(m.seq) || (m.seq as number) < 0 || keyGenOf(m.key_gen) === null) return null;
  if (typeof m.hash !== "string" || !/^[0-9a-f]{64}$/.test(m.hash) || typeof m.mac !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(m.mac)) return null;
  return m as { seq: number; key_gen: number; hash: string; mac: string };
}

export function recoveryRoutes(app: Hono<App>) {
  /**
   * Checks the recovery code and hands back what the device needs to make a new VK (audit T-11):
   * the recovery-wrapped VK, the personal vault's key generation, every live item's wrapped IK
   * (trash included) and the wrapped private key. A stage left by an earlier attempt is dropped.
   */
  app.post("/api/recovery/start", async (c) => {
    const b = await json(c);
    const r = await checkRecovery(c, b);
    if (r.res) return r.res;
    const g = await secondGate(c, r, b, true);
    if (g.res) return g.res;
    const id = r.row.id;
    const [vault, acct, items, seqRow] = await c.env.DB.batch<Record<string, unknown>>([
      c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(id),
      c.env.DB.prepare("SELECT wrapped_private_key, wrapped_private_key_v2 FROM account WHERE id = ?").bind(id),
      c.env.DB.prepare("SELECT id, revision, wrapped_ik FROM item WHERE vault_id = ? AND deleted_at IS NULL ORDER BY seq").bind(id),
      c.env.DB.prepare("SELECT COALESCE(MAX(seq), 0) AS seq FROM item WHERE vault_id = ?").bind(id),
      c.env.DB.prepare("DELETE FROM recovery_stage WHERE account_id = ?").bind(id),
    ]);
    return c.json({
      account_id: id,
      // ASVS V6.4.3: /stage and /reset ask for this when the account has a second step
      grant: g.grant,
      recovery_wrapped_vk: r.row.recovery_wrapped_vk,
      kdf: kdfOf(r.row),
      key_gen: (vault!.results[0] as { key_gen?: number } | undefined)?.key_gen ?? 0,
      wrapped_private_key: (acct!.results[0] as { wrapped_private_key?: string | null } | undefined)?.wrapped_private_key ?? null,
      // #1761: the X-Wing seed, wrapped by the old VK like the v1 private key
      wrapped_private_key_v2: (acct!.results[0] as { wrapped_private_key_v2?: string | null } | undefined)?.wrapped_private_key_v2 ?? null,
      // the vault's latest seq (tombstones too): a manifest signed under the new VK names it
      seq: (seqRow!.results[0] as { seq?: number } | undefined)?.seq ?? 0,
      items: items!.results,
    });
  });

  /**
   * An account with more items than one reset can carry sends the re-wrapped item keys here first,
   * in parts. Nothing in the vault changes: /api/recovery/reset applies the stage with the rest.
   */
  app.post("/api/recovery/stage", async (c) => {
    const b = await json(c);
    const items = rewrappedOf(b?.items);
    const keyGen = keyGenOf(b?.key_gen);
    if (!items || !items.length || keyGen === null) return c.json({ error: "invalid request" }, 400);
    const r = await checkRecovery(c, b);
    if (r.res) return r.res;
    const g = await secondGate(c, r, b, false);
    if (g.res) return g.res;
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM recovery_stage WHERE account_id = ?").bind(r.row.id).first<{ n: number }>();
    if ((n?.n ?? 0) + items.length > POLICY.recoveryStageMax) return c.json({ error: "too many items" }, 413);
    const now = Date.now();
    await c.env.DB.prepare(
      `INSERT OR REPLACE INTO recovery_stage (account_id, id, key_gen, revision, wrapped_ik, created_at)
       SELECT ?1, json_extract(j.value, '$.id'), ?2, json_extract(j.value, '$.revision'), json_extract(j.value, '$.wrapped_ik'), ?3
       FROM json_each(?4) j`,
    )
      .bind(r.row.id, keyGen, now, JSON.stringify(items))
      .run();
    return c.json({ staged: (n?.n ?? 0) + items.length });
  });

  app.post("/api/recovery/reset", async (c) => {
    const cfg = c.get("cfg");
    const b = await json(c);
    const newAk = b64Bytes(b?.new_ak, 32);
    const newSalt = b64Bytes(b?.new_salt, SALT_BYTES);
    const newKdf = parseKdf(b?.new_kdf);
    const newRak = b64Bytes(b?.new_recovery_auth, 32);
    // Audit T-11: the reset carries a NEW VK. Every live item's IK re-wrapped under it (here or
    // staged), the private key re-wrapped under it, and the key generation it was made against.
    const items = rewrappedOf(b?.items);
    const keyGen = keyGenOf(b?.key_gen);
    const newWpk = b?.new_wrapped_private_key ?? null;
    // #1761: the X-Wing seed re-wrapped under the new VK, when the account has one
    const newWpk2 = b?.new_wrapped_private_key_v2 ?? null;
    const manifest = manifestOf(b?.manifest);
    if (!newAk || !newSalt || !newRak || !isBlob(b?.new_wrapped_vk, 128) || !isBlob(b?.new_recovery_wrapped_vk, 128)) {
      return c.json({ error: "invalid request" }, 400);
    }
    if (!items || keyGen === null || (newWpk !== null && !isBlob(newWpk, 256)) || (newWpk2 !== null && !isBlob(newWpk2, 128)) || manifest === null) {
      return c.json({ error: "invalid request: a recovery makes a new vault key (key_gen, items)" }, 400);
    }
    if (manifest && manifest.key_gen !== keyGen + 1) return c.json({ error: "invalid request: manifest key_gen" }, 400);
    if (!newKdf) return c.json({ error: "KDF parameters out of range" }, 400);
    const r = await checkRecovery(c, b);
    if (r.res) return r.res;
    const g = await secondGate(c, r, b, false);
    if (g.res) return g.res;
    if (isKdfDowngrade(kdfOf(r.row), newKdf)) return c.json({ error: "KDF parameters may only be raised" }, 400);
    const id = r.row.id;
    // #1761: an app from before the X-Wing keys does not carry the seed: say so instead of "vault changed"
    if (newWpk2 === null) {
      const v2 = await c.env.DB.prepare("SELECT wrapped_private_key_v2 FROM account WHERE id = ?").bind(id).first<{ wrapped_private_key_v2: string | null }>();
      if (v2?.wrapped_private_key_v2) return c.json({ error: "update the app: this account has a post-quantum key the reset must re-wrap" }, 409);
    }
    const sent = JSON.stringify(items);
    // Every live item (trash included) must be covered at its current revision, by this request or the
    // stage, the key generation must be the one the device started from, and the private key must be
    // re-wrapped when there is one. Otherwise json('x') aborts the batch and nothing changes (409):
    // no item is left wrapped under the old VK.
    const guard = c.env.DB.prepare(
      `SELECT CASE WHEN
           (SELECT key_gen FROM vault WHERE id = ?1) = ?2
       AND ((SELECT wrapped_private_key FROM account WHERE id = ?1) IS NULL) = (?3 IS NULL)
       AND ((SELECT wrapped_private_key_v2 FROM account WHERE id = ?1) IS NULL) = (?6 IS NULL)
       AND (SELECT COUNT(*) FROM item i WHERE i.vault_id = ?1 AND i.deleted_at IS NULL AND NOT (
              EXISTS (SELECT 1 FROM json_each(?4) j WHERE json_extract(j.value, '$.id') = i.id AND json_extract(j.value, '$.revision') = i.revision)
           OR EXISTS (SELECT 1 FROM recovery_stage s WHERE s.account_id = ?1 AND s.key_gen = ?2 AND s.id = i.id AND s.revision = i.revision))) = 0
       AND (?5 IS NULL OR ?5 = (SELECT COALESCE(MAX(seq), 0) FROM item WHERE vault_id = ?1))
       THEN 1 ELSE json('vault changed') END AS ok`,
    ).bind(id, keyGen, newWpk, sent, manifest ? manifest.seq : null, newWpk2);
    try {
      await c.env.DB.batch([
        guard,
        c.env.DB.prepare(
          `UPDATE item SET wrapped_ik = COALESCE(
             (SELECT json_extract(j.value, '$.wrapped_ik') FROM json_each(?2) j WHERE json_extract(j.value, '$.id') = item.id),
             (SELECT s.wrapped_ik FROM recovery_stage s WHERE s.account_id = ?1 AND s.id = item.id))
           WHERE vault_id = ?1 AND deleted_at IS NULL`,
        ).bind(id, sent),
        // writes made under the old VK (a device still holding it) are refused from now on
        c.env.DB.prepare("UPDATE vault SET key_gen = key_gen + 1 WHERE id = ?").bind(id),
        c.env.DB.prepare(
          `UPDATE account SET kdf_m = ?, kdf_t = ?, kdf_p = ?, salt = ?, auth_hash = ?, pepper_ver = ?, wrapped_vk = ?,
             recovery_wrapped_vk = ?, recovery_auth_hash = ?, recovery_pepper_ver = ?, device_key = 0, key_only = 0,
             wrapped_private_key = COALESCE(?, wrapped_private_key), wrapped_private_key_v2 = COALESCE(?, wrapped_private_key_v2) WHERE id = ?`,
        ).bind(
          newKdf.m, newKdf.t, newKdf.p, toB64url(newSalt), await currentAuthHash(cfg, newAk), cfg.pepperVer, b!.new_wrapped_vk as string,
          b!.new_recovery_wrapped_vk as string, await currentAuthHash(cfg, newRak), cfg.pepperVer, newWpk, newWpk2, id,
        ),
        // earlier versions are wrapped under the old VK (as when a member leaves a shared vault, T-09)
        c.env.DB.prepare("DELETE FROM item_history WHERE vault_id = ?").bind(id),
        // the manifest was signed with the old VK: the device's new one replaces it (or none until its next write)
        c.env.DB.prepare("DELETE FROM vault_manifest WHERE vault_id = ?").bind(id),
        ...(manifest
          ? [
              c.env.DB.prepare("INSERT INTO vault_manifest (vault_id, seq, key_gen, hash, mac, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(
                id, manifest.seq, manifest.key_gen, manifest.hash, manifest.mac, Date.now(),
              ),
            ]
          : []),
        // trusted contacts hold the old VK sealed to them: the grantor names them again
        c.env.DB.prepare("UPDATE emergency_access SET stale = 1 WHERE grantor_id = ?").bind(id),
        c.env.DB.prepare("DELETE FROM recovery_stage WHERE account_id = ?").bind(id),
        c.env.DB.prepare("DELETE FROM recovery_hold WHERE account_id = ?").bind(id),
        // The old recovery code is now useless; sign out everywhere.
        c.env.DB.prepare("DELETE FROM session WHERE account_id = ?").bind(r.row.id),
        // The recovery code is the way back when a security key is lost: the keys go too.
        c.env.DB.prepare("DELETE FROM security_key WHERE account_id = ?").bind(r.row.id),
        c.env.DB.prepare("DELETE FROM login_device WHERE account_id = ?").bind(r.row.id), // #5584
        // ... and World ID with them (it stands only next to a key, #568)
        c.env.DB.prepare("UPDATE account SET worldid_nullifier = NULL, worldid_kind = NULL, worldid_at = NULL WHERE id = ?").bind(r.row.id),
        // Audit T-11: passkeys and remote MCP tokens could still open the account (or read
        // aliases) for whoever took it over; the recovery is the owner taking it back.
        c.env.DB.prepare("DELETE FROM passkey WHERE account_id = ?").bind(r.row.id),
        // #3506: the devices that opened without the PIN wrapped the old VK; the setting goes back to "required"
        c.env.DB.prepare("DELETE FROM key_pin_wrap WHERE account_id = ?").bind(r.row.id),
        // #5169: and every device's passcode
        c.env.DB.prepare("DELETE FROM device_pin WHERE account_id = ?").bind(r.row.id),
        c.env.DB.prepare("UPDATE account SET key_pin_optional = 0 WHERE id = ?").bind(r.row.id),
        c.env.DB.prepare("DELETE FROM mcp_token WHERE account_id = ?").bind(r.row.id),
        // #4379: the apps connected by OAuth too
        c.env.DB.prepare("DELETE FROM mcp_oauth_token WHERE account_id = ?").bind(r.row.id),
        c.env.DB.prepare("DELETE FROM mcp_code WHERE account_id = ?").bind(r.row.id),
        // ... and so do the authenticator app and its backup codes
        clearCodes(c, r.row.id),
        c.env.DB.prepare("DELETE FROM login_pending WHERE account_id = ?").bind(r.row.id),
        c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(r.keys[0]![0]),
      ]);
    } catch {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(id).first<{ key_gen: number }>();
      return c.json({ error: "vault changed", key_gen: g?.key_gen ?? 0 }, 409);
    }
    await audit(c, r.row.id, "recovery_reset");
    // #1694: the owner hears of it at once (a reset they did not make is someone holding their recovery code).
    // #1656: a reset of a key-only account also ended that mode (new password-wrapped VK; the keys were removed above).
    if (r.row.key_only) await audit(c, r.row.id, "key_only_reset");
    await notifyAccount(c, r.row.id, r.row.key_only ? "key_only_reset" : "recovery_reset");
    return c.json({ ok: true });
  });

  // ----- #5864: a new recovery code while signed in (for whoever no longer has the old one) -----
  // Only recovery_wrapped_vk / recovery_auth_hash / recovery_pepper_ver change, in one statement: the vault key,
  // the items, passkeys, security keys, the authenticator app and every session stay as they are. The device
  // wraps the VK it holds open under the new code; the code itself never reaches the server. Asks for the master
  // password (AK) and, on an account with a second step, that step too. Wrong answers count against their own
  // budget (`recode:<account>`, the sign-in's per-address allowance), like stepUp.

  /** The master password again, counted. The keys of the claim when right, else the response. */
  const recodePassword = async (c: C, id: string, raw: unknown): Promise<{ keys: [string, number][]; now: number } | { res: Response }> => {
    const ak = b64Bytes(raw, 32);
    if (!ak) return { res: c.json({ error: "invalid request" }, 400) };
    const keys: [string, number][] = [[`recode:${id}`, POLICY.loginMaxPerEmailIp]];
    const now = Date.now();
    const wait = await claimAttempt(c, keys, now);
    if (wait) return { res: tooManyAttempts(c, wait) };
    const row = await c.env.DB.prepare("SELECT auth_hash, pepper_ver FROM account WHERE id = ?").bind(id).first<{ auth_hash: string; pepper_ver: number }>();
    if (!row) return { res: unauthorized(c) };
    if (!(await matchesAuth(c.get("cfg"), ak, row.auth_hash, row.pepper_ver))) {
      await failAttempt(c, keys, now);
      await audit(c, id, "recovery_code_replace_fail");
      return { res: c.json({ error: "invalid credentials" }, 403) };
    }
    ak.fill(0);
    return { keys, now };
  };

  /** The second steps this account takes here (the sign-in's, without World ID), and whether it has one at all. */
  const recodeKinds = async (c: C, id: string) => {
    const k = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM security_key WHERE account_id = ?").bind(id).first<{ n: number }>();
    const codes = await codeKinds(c, id);
    return { need: (k?.n ?? 0) > 0 || codes.totp, kinds: kindsOf(c, k?.n ?? 0, codes) };
  };

  // 1. the password is right? Which second step to ask for, and (with a key) the request to touch it with.
  app.post("/api/account/recovery-code/options", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const p = await recodePassword(c, id, (await json(c))?.ak);
    if ("res" in p) return p.res;
    const step = await recodeKinds(c, id);
    if (!step.kinds.includes("security_key")) return c.json({ second: step.need, kinds: step.kinds });
    const options = await keyStepOptions(c, id);
    if (!options) return c.json({ second: step.need, kinds: step.kinds.filter((k) => k !== "security_key") });
    const challengeId = toB64url(randomToken());
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(p.now),
      c.env.DB.prepare("INSERT INTO webauthn_challenge (id, kind, account_id, email, challenge, prf_salts, expires_at) VALUES (?, 'recovery_code', ?, NULL, ?, '{}', ?)").bind(
        challengeId, id, options.challenge, p.now + POLICY.challengeMs,
      ),
    ]);
    return c.json({ second: step.need, kinds: step.kinds, challenge_id: challengeId, options });
  });

  // 2. the new code's wrapped VK and its proof (RAK), after the person typed the new code back in on the device
  app.post("/api/account/recovery-code", requireSession, async (c) => {
    const cfg = c.get("cfg");
    const id = c.get("session").accountId;
    const b = await json(c);
    const rak = b64Bytes(b?.recovery_auth, 32);
    const keyGen = keyGenOf(b?.key_gen);
    if (!rak || keyGen === null || !isBlob(b?.recovery_wrapped_vk, 128)) return c.json({ error: "invalid request" }, 400);
    const p = await recodePassword(c, id, b?.ak);
    if ("res" in p) return p.res;
    const step = await recodeKinds(c, id);
    if (step.need) {
      const kind = b?.kind;
      if (typeof kind !== "string" || !step.kinds.includes(kind as never)) {
        return c.json({ error: "second factor required", kinds: step.kinds }, 403);
      }
      let ok = false;
      if (kind === "security_key") {
        const chId = typeof b?.challenge_id === "string" && /^[A-Za-z0-9_-]{43}$/.test(b.challenge_id) ? b.challenge_id : "";
        const ch = await c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE id = ? AND kind = 'recovery_code' RETURNING account_id, challenge, expires_at")
          .bind(chId)
          .first<{ account_id: string; challenge: string; expires_at: number }>();
        ok = !!ch && ch.account_id === id && ch.expires_at >= Date.now() && (await keySignatureOk(c, id, ch.challenge, b?.credential));
      } else if (kind === "totp") ok = await checkTotp(c, id, b?.code);
      else if (kind === "backup") ok = await useBackup(c, id, b?.code);
      if (!ok) {
        await failAttempt(c, p.keys, p.now);
        await audit(c, id, "recovery_code_replace_second_fail");
        return c.json({ error: "invalid second factor" }, 401);
      }
    }
    // the VK the device wrapped must be the one the personal vault is under now (a recovery reset elsewhere makes a new one)
    const res = await c.env.DB.prepare(
      `UPDATE account SET recovery_wrapped_vk = ?1, recovery_auth_hash = ?2, recovery_pepper_ver = ?3
       WHERE id = ?4 AND COALESCE((SELECT key_gen FROM vault WHERE id = ?4), 0) = ?5`,
    )
      .bind(b!.recovery_wrapped_vk as string, await currentAuthHash(cfg, rak), cfg.pepperVer, id, keyGen)
      .run();
    rak.fill(0);
    if (!res.meta.changes) {
      const g = await c.env.DB.prepare("SELECT key_gen FROM vault WHERE id = ?").bind(id).first<{ key_gen: number }>();
      return c.json({ error: "vault changed", key_gen: g?.key_gen ?? 0 }, 409);
    }
    // a recovery someone started with the old code (its stage, a hold and its grant) has nothing left to stand on
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM recovery_stage WHERE account_id = ?").bind(id),
      c.env.DB.prepare("DELETE FROM recovery_hold WHERE account_id = ?").bind(id),
    ]);
    await audit(c, id, "recovery_code_replaced");
    await notifyAccount(c, id, "recovery_code_replaced");
    return c.json({ ok: true });
  });

  const expired = () =>
    page("Link expired", "<h1>This link has expired or was already used</h1>" + msg(
      "Nothing is pending for this link. If you did not ask for a recovery, sign in and make a new recovery code.",
      "このリンクで取り消すものはありません。復旧を申し込んだ覚えがなければ、サインインして回復コードを作り直してください。",
    ));
  const holdOf = async (c: C, t: unknown) =>
    tokenOk(t)
      ? await c.env.DB.prepare("SELECT account_id FROM recovery_hold WHERE cancel_hash = ? AND ready_at IS NOT NULL").bind(await sha256Hex(utf8(t))).first<{ account_id: string }>()
      : null;

  app.get(CANCEL_RECOVERY_PATH, async (c) => {
    const t = c.req.query("t");
    if (!(await holdOf(c, t))) return c.html(expired(), 404);
    return c.html(
      page(
        "Cancel recovery",
        `<h1>${escHtml(loadConfig(c.env).appName)}</h1>` +
          msg("Press the button to cancel the recovery that was asked for without your second step.", "ボタンを押すと、2 段階目なしで申し込まれた復旧を取り消します。") +
          `<form method="post" action="${CANCEL_RECOVERY_PATH}"><input type="hidden" name="t" value="${escHtml(t ?? "")}"><button type="submit">Cancel recovery / 復旧を取り消す</button></form>`,
      ),
      200,
      // #3365: the page with the POST form says same-origin, else the browser sends the form with "Origin: null"
      { "Referrer-Policy": "same-origin" },
    );
  });

  app.post(CANCEL_RECOVERY_PATH, async (c) => {
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const row = await holdOf(c, form["t"]);
    if (!row) return c.html(expired(), 404);
    await c.env.DB.prepare("DELETE FROM recovery_hold WHERE account_id = ?").bind(row.account_id).run();
    await audit(c, row.account_id, "recovery_hold_cancel");
    return c.html(
      page("Cancelled", "<h1>Recovery cancelled</h1>" + msg(
        "The recovery code alone will not reset this account. Sign in and make a new recovery code: someone else knows the old one.",
        "取り消しました。回復コードだけでは再設定できません。前の回復コードは他人に知られているので、サインインして作り直してください。",
      )),
    );
  });
}
