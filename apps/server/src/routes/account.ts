// ---------- deleting the account ----------
// The account holder deletes everything the server keeps for them: personal
// vault items, shared vaults they are the only member of, their membership of
// other shared vaults, attachments (R2), aliases (and their routing rules),
// passkeys, sessions, MCP tokens, emergency access in both directions, plan
// rows, domains and their own audit rows. One D1 batch, so it happens fully or
// not at all; R2 objects follow (a failure there is picked up by the daily
// sweep, which removes files of vaults that no longer exist).
//
// Refused (409) while it would break someone else or lose something paid for:
// a shared vault with other members where the caller is the only owner (make
// another member an owner, or remove them, first), and a purchased domain that
// has not expired or a domain purchase in progress.
// Needs the master password (AK) and the account email typed again.

import { type Hono } from "hono";
import { toB64url } from "@cap/core/encoding";
import { isKdfDowngrade, SALT_BYTES } from "@cap/core/params";
import { removeRows as removeAttachments } from "../attachments.ts";
import { removeAliasRoute } from "../routing.ts";
import { isServerAliasDomain } from "../aliaspool.ts";
import { retireStatements } from "../aliasretired.ts";
import { edition } from "../edition.ts";
import { b64Bytes, currentAuthHash, isBlob, matchesAuth, normEmail } from "../util.ts";
import { type App, audit, type C, claimAttempt, claimAttemptWith, failAttempt, ipOf, json, kdfOf, loginKeys, newSession, parseKdf, renewSession, requireSession, sealSoon, sessionKeyOf, tooManyAttempts, unauthorized } from "../http.ts";
import { startSecondStep } from "./seckeys.ts";
import { finishSignIn, signInReads } from "../signin.ts";
import { accountBody, withFirst } from "../first.ts";
import { keyOnlyRefusal } from "./keyonly.ts";
import { claimTicket, ssoTicketOf, ticketValid } from "./sso.ts";

export function accountRoutes(app: Hono<App>) {
  app.post("/api/login", async (c) => {
    const cfg = c.get("cfg");
    const b = await json(c);
    const email = normEmail(b?.email);
    const ak = b64Bytes(b?.ak, 32);
    if (!email || !ak) return c.json({ error: "invalid request" }, 400);
    const sk = await sessionKeyOf(c);
    if (sk instanceof Response) return sk;
    const ip = ipOf(c);
    const now = Date.now();
    const keys = await loginKeys(email, ip);
    // a service account (v1.1) signs in only through /api/service-accounts/login
    // #3351: the account's row is read in the round trip that counts the try (and says in the same row whether
    // the company's directory turned the account off, which was a read of its own)
    const claim = await claimAttemptWith(c, keys, now, [
      c.env.DB.prepare("SELECT id, auth_hash, pepper_ver, wrapped_vk, email_verified_at, key_only, disabled_at FROM account WHERE email = ? AND service_owner IS NULL").bind(email),
    ]);
    if (claim.wait) return tooManyAttempts(c, claim.wait);
    // Company sign-in required: the identity provider's ticket for this email comes first.
    // It is checked here and spent only once the password is right.
    const ticket = ssoTicketOf(b?.sso_ticket);
    if (cfg.sso?.required && !(ticket && (await ticketValid(c, ticket, email, now)))) return c.json({ error: "sso required" }, 403);

    const row =
      (claim.more[0]?.results?.[0] as
        | { id: string; auth_hash: string; pepper_ver: number; wrapped_vk: string; email_verified_at: number | null; key_only: number; disabled_at: number | null }
        | undefined) ?? null;
    // Compare even for unknown emails so timing does not reveal existence.
    const ok = (await matchesAuth(cfg, ak, row?.auth_hash, row?.pepper_ver)) && !!row;
    if (!ok || !row) {
      await failAttempt(c, keys, now);
      await audit(c, row?.id ?? null, "login_fail");
      return c.json({ error: "invalid credentials" }, 401);
    }
    // 監査 T-08 (#1547): with EMAIL_VERIFY=1 an address not yet proven signs in nowhere, with the answer a wrong
    // password gets (counted the same). Otherwise signing in after sign-up would still tell a taken address
    // (the sign-up's 201 is the same for both) from a new one. The link in the mail lets the owner in.
    if (cfg.verifyEmail && row.email_verified_at === null) {
      await failAttempt(c, keys, now);
      await audit(c, row.id, "login_unverified");
      return c.json({ error: "invalid credentials" }, 401);
    }
    if (row.disabled_at != null) {
      await audit(c, row.id, "login_disabled");
      return c.json({ error: "account disabled" }, 403);
    }
    if (cfg.sso?.required && !(await (await claimTicket(c, ticket!, email, row.id, now)).run()).meta.changes) {
      return c.json({ error: "sso required" }, 403);
    }
    // 監査 T-15: the password is right, so this is the one moment the AK is here: move the stored hash to
    // the newest pepper (PEPPER_NEXT). Guarded by the old hash, so a password changed meanwhile is not undone.
    if (row.pepper_ver < cfg.pepperVer) {
      await c.env.DB.prepare("UPDATE account SET auth_hash = ?, pepper_ver = ? WHERE id = ? AND auth_hash = ? AND pepper_ver = ?")
        .bind(await currentAuthHash(cfg, ak), cfg.pepperVer, row.id, row.auth_hash, row.pepper_ver)
        .run();
    }
    // #1656: key-only mode — the password is right, but it opens nothing here (no session, no second step).
    // Counted as a success (the password was right): the device says to use a security key or the recovery code.
    if (row.key_only) {
      await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
      await audit(c, row.id, "login_key_only");
      return keyOnlyRefusal(c);
    }
    // #3351: what the rest needs to read, in one round trip (src/signin.ts). If that fails: one by one, as before.
    const reads = await signInReads(c, row.id, now).catch((e) => (console.error("sign-in reads", String((e as Error)?.message ?? e).slice(0, 200)), null));
    // a security key, if the account has one, is the second step: no session yet
    if (!reads || reads.kinds.length) {
      const second = await startSecondStep(c, row.id, now, sk);
      if (second) return c.json(second);
    }
    // ASVS V6.3.3: the server asks for a second step and the account has none: a session that can only set one
    // up (src/http.ts ENROLL_PATHS), then the owner signs in again through it. No wrapped_vk: nothing to open.
    const enrollOnly = cfg.requireSecondFactor !== "off";
    const auditKind = enrollOnly ? "login_enroll_only" : "login";
    // the failures are forgotten, the audit row and the session written: in one round trip
    let session = reads && !reads.kinds.length ? await finishSignIn(c, { accountId: row.id, now, pubJwk: sk, enrollOnly, auditKind, limitKey: keys[0]![0], keys, reads }) : null;
    if (!session) {
      await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
      await audit(c, row.id, auditKind);
      session = await newSession(c, row.id, now, sk, enrollOnly);
    }
    if (enrollOnly) {
      const kinds = cfg.requireSecondFactor === "hardware" ? ["security_key"] : ["security_key", "totp"];
      return c.json({ ...session, account_id: row.id, second_factor_setup: { kinds } });
    }
    // #3352: with `include`, what the app reads next comes in the same answer (src/first.ts)
    return c.json(await withFirst(c, { ...session, account_id: row.id, wrapped_vk: row.wrapped_vk }, b?.include, { accountId: row.id, enrollOnly: false, service: false }));
  });

  app.post("/api/logout", requireSession, async (c) => {
    const s = c.get("session");
    await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ?").bind(s.tokenHash).run();
    await audit(c, s.accountId, "logout");
    // ASVS V14.3.1 (#1494): the browser drops this origin's HTTP cache. Not "storage": what stays there is the
    // device's own choice (device key, opt-in offline copy, last email, layout), sealed or not vault data;
    // the session-only data (keep-open seal, item draft) is removed by the app itself (apps/web/src/ui/autolock.ts signOut).
    c.header("Clear-Site-Data", '"cache"');
    return c.json({ ok: true });
  });

  // ASVS V7.2.4 (#1476): the unlock after a lock is a re-authentication: the AK again, a new token, the old one ends.
  // Failures count like a sign-in (same limit keys), so a stolen token cannot be used to guess the password faster.
  app.post("/api/session/renew", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const ak = b64Bytes(b?.ak, 32);
    if (!ak) return c.json({ error: "invalid request" }, 400);
    const now = Date.now();
    const row = await c.env.DB.prepare("SELECT email, auth_hash, pepper_ver, key_only FROM account WHERE id = ?")
      .bind(s.accountId)
      .first<{ email: string; auth_hash: string; pepper_ver: number; key_only: number }>();
    if (!row) return unauthorized(c);
    // #1656: in key-only mode the password does not unlock: a key (passkey sign-in) does
    if (row.key_only) return keyOnlyRefusal(c);
    const keys = await loginKeys(row.email, ipOf(c));
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);
    if (!(await matchesAuth(c.get("cfg"), ak, row.auth_hash, row.pepper_ver))) {
      await failAttempt(c, keys, now);
      await audit(c, s.accountId, "session_renew_fail");
      // 403, not 401: the session itself is still good, only the password was wrong
      return c.json({ error: "invalid credentials" }, 403);
    }
    const renewed = await renewSession(c, s.tokenHash, now);
    if (!renewed) return unauthorized(c);
    await audit(c, s.accountId, "session_renew");
    // #3352: with `include`, what the app reads after the unlock comes in the same answer (src/first.ts)
    return c.json(await withFirst(c, renewed, b?.include, { accountId: s.accountId, enrollOnly: s.enrollOnly === true, service: s.service === true }));
  });

  app.get("/api/account", requireSession, async (c) => {
    const body = await accountBody(c, c.get("session").accountId);
    return body ? c.json(body) : unauthorized(c);
  });

  app.post("/api/account/password", requireSession, async (c) => {
    const cfg = c.get("cfg");
    const s = c.get("session");
    const b = await json(c);
    const ak = b64Bytes(b?.ak, 32);
    const newAk = b64Bytes(b?.new_ak, 32);
    const newSalt = b64Bytes(b?.new_salt, SALT_BYTES);
    const newKdf = parseKdf(b?.new_kdf);
    if (!ak || !newAk || !newSalt || !isBlob(b?.new_wrapped_vk, 128)) return c.json({ error: "invalid request" }, 400);
    if (!newKdf) return c.json({ error: "KDF parameters out of range" }, 400);

    const row = await c.env.DB.prepare("SELECT auth_hash, pepper_ver, kdf_m, kdf_t, kdf_p, device_key, key_only FROM account WHERE id = ?")
      .bind(s.accountId)
      .first<{ auth_hash: string; pepper_ver: number; kdf_m: number; kdf_t: number; kdf_p: number; device_key: number; key_only: number }>();
    if (!row) return unauthorized(c);
    if (!(await matchesAuth(cfg, ak, row.auth_hash, row.pepper_ver))) {
      await audit(c, s.accountId, "password_change_fail");
      return c.json({ error: "invalid credentials" }, 403);
    }
    if (isKdfDowngrade(kdfOf(row), newKdf)) return c.json({ error: "KDF parameters may only be raised" }, 400);
    // v0.22: whether the new wrapping mixes in a device key. Absent: unchanged.
    if (b?.device_key !== undefined && typeof b.device_key !== "boolean") return c.json({ error: "invalid request" }, 400);
    const dk = typeof b?.device_key === "boolean" ? (b.device_key ? 1 : 0) : null;
    // #1656: key-only mode keeps no password-wrapped VK (the one sent is dropped), and the device key cannot be turned on
    if (row.key_only && dk === 1 && row.device_key === 0) return c.json({ error: "the device key cannot be turned on in key-only mode", key_only: true }, 409);
    const newWrapped = row.key_only ? "" : (b!.new_wrapped_vk as string);

    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE account SET kdf_m = ?, kdf_t = ?, kdf_p = ?, salt = ?, auth_hash = ?, pepper_ver = ?, wrapped_vk = ?, device_key = COALESCE(?, device_key) WHERE id = ?").bind(
        newKdf.m,
        newKdf.t,
        newKdf.p,
        toB64url(newSalt),
        await currentAuthHash(cfg, newAk),
        cfg.pepperVer,
        newWrapped,
        dk,
        s.accountId,
      ),
      // Sign out every other session.
      c.env.DB.prepare("DELETE FROM session WHERE account_id = ? AND token_hash <> ?").bind(s.accountId, s.tokenHash),
      // #5169: every device's passcode is set again after the new password
      c.env.DB.prepare("DELETE FROM device_pin WHERE account_id = ?").bind(s.accountId),
      // Audit T-11: remote MCP tokens go too (made again with the new password).
      // Passkeys stay: they wrap the same VK, which a password change does not replace.
      c.env.DB.prepare("DELETE FROM mcp_token WHERE account_id = ?").bind(s.accountId),
      // #4379: and the apps connected by OAuth (claude.ai, ChatGPT; the hosted edition), with their open codes
      c.env.DB.prepare("DELETE FROM mcp_oauth_token WHERE account_id = ?").bind(s.accountId),
      c.env.DB.prepare("DELETE FROM mcp_code WHERE account_id = ?").bind(s.accountId),
    ]);
    await audit(c, s.accountId, dk === null || dk === row.device_key ? "password_change" : dk ? "device_key_on" : "device_key_off");
    return c.json({ ok: true });
  });

  app.post("/api/account/delete", requireSession, async (c) => {
    const cfg = c.get("cfg");
    const s = c.get("session");
    const b = await json(c);
    const ak = b64Bytes(b?.ak, 32);
    const confirm = normEmail(b?.confirm_email);
    if (!ak) return c.json({ error: "invalid request" }, 400);
    const db = c.env.DB;
    const row = await db.prepare("SELECT auth_hash, pepper_ver, email FROM account WHERE id = ?").bind(s.accountId).first<{ auth_hash: string; pepper_ver: number; email: string }>();
    if (!row) return unauthorized(c);
    if (!(await matchesAuth(cfg, ak, row.auth_hash, row.pepper_ver))) {
      await audit(c, s.accountId, "account_delete_fail");
      return c.json({ error: "invalid credentials" }, 403);
    }
    if (confirm !== row.email) return c.json({ error: "type the account email to confirm" }, 400);

    return removeAccount(c, s.accountId, "account_delete");
  });
}

/**
 * Removes the account `accountId` and everything the server keeps for it (see
 * the comment on POST /api/account/delete), or answers 409 with what blocks it.
 * Used by the account holder and by the admin (DELETE /api/admin/accounts/:id);
 * `kind` is the anonymous audit line left behind.
 */
export async function removeAccount(c: C, accountId: string, kind: "account_delete" | "admin_account_delete"): Promise<Response> {
  const cfg = c.get("cfg");
  const db = c.env.DB;
  const now = Date.now();
  const { results: soleOwner } = await db
    .prepare(
      `SELECT m.vault_id FROM vault_member m JOIN vault v ON v.id = m.vault_id
       WHERE m.account_id = ?1 AND v.kind = 'shared' AND m.role = 'owner'
         AND NOT EXISTS (SELECT 1 FROM vault_member o WHERE o.vault_id = m.vault_id AND o.account_id <> m.account_id AND o.role = 'owner')
         AND EXISTS (SELECT 1 FROM vault_member o JOIN account oa ON oa.id = o.account_id
                     WHERE o.vault_id = m.vault_id AND o.account_id <> m.account_id AND (oa.service_owner IS NULL OR oa.service_owner <> ?1))`,
    )
    .bind(accountId)
    .all<{ vault_id: string }>();
  const { results: domains } = await db
    .prepare(
      `SELECT domain FROM user_domain WHERE account_id = ? AND source = 'purchased' AND status <> 'removed' AND (expires_at IS NULL OR expires_at > ?)
       UNION SELECT domain FROM domain_purchase WHERE account_id = ? AND status IN ('charging', 'paid')`,
    )
    .bind(accountId, now, accountId)
    .all<{ domain: string }>();
  if (soleOwner.length || domains.length) {
    return c.json(
      {
        error: "the account cannot be deleted yet",
        shared_vaults: soleOwner.map((r) => r.vault_id),
        domains: domains.map((r) => r.domain),
      },
      409,
    );
  }

  // Vaults that go away with the account: the personal one and shared ones with no other member.
  const { results: solo } = await db
    .prepare(
      `SELECT m.vault_id FROM vault_member m JOIN vault v ON v.id = m.vault_id
       WHERE m.account_id = ?1 AND v.kind = 'shared'
         AND NOT EXISTS (SELECT 1 FROM vault_member o JOIN account oa ON oa.id = o.account_id
                         WHERE o.vault_id = m.vault_id AND o.account_id <> m.account_id AND (oa.service_owner IS NULL OR oa.service_owner <> ?1))`,
    )
    .bind(accountId)
    .all<{ vault_id: string }>();
  const gone = [accountId, ...solo.map((r) => r.vault_id)];
  const { results: rules } = await db
    .prepare(
      `SELECT route_rule_id FROM alias WHERE account_id = ?1 AND route_rule_id IS NOT NULL
       UNION ALL SELECT route_rule_id FROM forward_domain WHERE account_id = ?1 AND route_rule_id IS NOT NULL`,
    )
    .bind(accountId)
    .all<{ route_rule_id: string }>();

  // Zones of the account's own domains: their catch-all must stop sending to us once the rows are gone.
  const { results: zones } = await db
    .prepare("SELECT zone_id FROM user_domain WHERE account_id = ? AND status <> 'removed' AND zone_id IS NOT NULL AND zone_id <> ''")
    .bind(accountId)
    .all<{ zone_id: string }>();

  // Relayed aliases on the server's shared domains are retired, never handed out again (src/aliasretired.ts).
  const { results: relayed } = await db
    .prepare("SELECT address FROM alias WHERE account_id = ? AND kind = 'relay'")
    .bind(accountId)
    .all<{ address: string }>();
  const shared = relayed.map((r) => r.address).filter((a) => isServerAliasDomain(cfg, a.slice(a.lastIndexOf("@") + 1)));
  const retire = await retireStatements(db, shared, now);

  const by = (sqlText: string) => db.prepare(sqlText).bind(accountId);
  await db.batch([
    ...retire,
    ...gone.flatMap((v) => [
      db.prepare("DELETE FROM item WHERE vault_id = ?").bind(v),
      db.prepare("DELETE FROM vault_member WHERE vault_id = ?").bind(v),
      db.prepare("DELETE FROM vault WHERE id = ?").bind(v),
    ]),
    by("DELETE FROM vault_member WHERE account_id = ?"),
    // the account's service accounts (v1.1) go with it
    by("DELETE FROM session WHERE account_id IN (SELECT id FROM account WHERE service_owner = ?)"),
    by("DELETE FROM vault_member WHERE account_id IN (SELECT id FROM account WHERE service_owner = ?)"),
    by("UPDATE audit SET account_id = NULL, ip = NULL WHERE account_id IN (SELECT id FROM account WHERE service_owner = ?)"),
    by("DELETE FROM account WHERE service_owner = ?"),
    by("DELETE FROM alias_message WHERE alias_id IN (SELECT id FROM alias WHERE account_id = ?)"),
    by("DELETE FROM alias_sender WHERE alias_id IN (SELECT id FROM alias WHERE account_id = ?)"),
    by("DELETE FROM alias WHERE account_id = ?"),
    db.prepare("DELETE FROM emergency_access WHERE grantor_id = ? OR grantee_id = ?").bind(accountId, accountId),
    // CAP SECURITY PRO for WordPress (#1849): the sites of the account's keys, then the keys
    // (#4810) and every row of those sites (watch, self-test jobs, CSP, countries, the audit log) before the sites
    //   (the same tables as WP_SITE_TABLES + WP_AUDIT_TABLES in cloud/wplicense.ts; written out here so the open
    //   core does not import the hosted code. test/cloud/wplicense.unit.test.ts checks the two lists agree)
    ...["wp_baseline", "wp_seen", "wp_watch_event", "wp_selftest_job", "wp_csp_key", "wp_csp", "wp_geo_last", "wp_geo_block", "wp_audit", "wp_audit_anchor"].map((tbl) =>
      by(`DELETE FROM ${tbl} WHERE site_id IN (SELECT id FROM wp_site WHERE license_id IN (SELECT id FROM wp_license WHERE account_id = ?))`),
    ),
    by("DELETE FROM wp_site WHERE license_id IN (SELECT id FROM wp_license WHERE account_id = ?)"),
    ...["session", "passkey", "key_pin_wrap", "mcp_token", "mcp_oauth_token", "mcp_code", "webauthn_challenge", "account_plan", "user_domain", "forward_domain", "domain_notice", "security_key", "login_device", "login_pending", "support_msg", "support_ticket", "alias_lapse", "alias_lapsed_use", "promo_use", "wp_license", "wp_checkout"].map((tbl) =>
      by(`DELETE FROM ${tbl} WHERE account_id = ?`),
    ),
    // Family plan (#1449): the person's membership, the members of a family they own, and their open invites.
    by("DELETE FROM family_member WHERE member_id = ?1 OR owner_id = ?1"),
    by("DELETE FROM family_invite WHERE owner_id = ?"),
    // Payment records stay 7 years (privacy policy; tax law) without the account (#1449, migration 0047):
    // amounts, dates and the provider's numbers only. account_plan above held the card digits and the
    // customer id, and is gone. The daily cron removes them after 7 years (src/cloud/retention.ts).
    ...["plan_payment", "domain_purchase", "store_sub", "wp_payment"].map((tbl) => by(`UPDATE ${tbl} SET account_id = NULL WHERE account_id = ?`)),
    // An open crypto invoice can no longer be paid; money that already came but was not applied goes to the
    // operator (status 'late' = refund by hand, the hosted edition's payment code tells the operator).
    by(
      `UPDATE crypto_invoice SET account_id = NULL,
         status = CASE WHEN status = 'open' THEN 'expired' WHEN status = 'paid' AND applied_at IS NULL THEN 'late' ELSE status END
       WHERE account_id = ?`,
    ),
    // the account's audit rows stay without the account id and the address (the chained log keeps its order)
    by("UPDATE audit SET account_id = NULL, ip = NULL WHERE account_id = ?"),
    by("UPDATE invite SET used_by = NULL WHERE used_by = ?"),
    by("DELETE FROM account WHERE id = ?"),
    // One line without the account id or address: that an account was deleted, and when.
    db.prepare("INSERT INTO audit (account_id, at, kind, ip) VALUES (NULL, ?, ?, NULL)").bind(now, kind),
  ]);
  sealSoon(c);

  let files = 0;
  if (c.env.FILES) {
    try {
      const ph = gone.map(() => "?").join(",");
      const { results } = await db.prepare(`SELECT id FROM attachment WHERE vault_id IN (${ph})`).bind(...gone).all<{ id: string }>();
      files = await removeAttachments(db, c.env.FILES, results.map((r) => r.id));
    } catch {
      /* the daily sweep removes files of vaults that no longer exist */
    }
  }
  if (cfg.aliasRouting) {
    for (const r of rules) {
      try {
        await removeAliasRoute(cfg.aliasRouting, r.route_rule_id);
      } catch {
        /* a rule left behind only points at an address that no longer exists: the email handler rejects it */
      }
    }
  }
  if (zones.length && edition.afterAccountDelete) {
    try {
      await edition.afterAccountDelete(cfg, zones.map((z) => z.zone_id));
    } catch (e) {
      console.error("after account delete", String((e as Error).message).slice(0, 200));
    }
  }
  return c.json({ ok: true, vaults: gone.length, files });
}
