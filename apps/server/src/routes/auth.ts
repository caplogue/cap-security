// ---------- routes ----------

import { edition } from "../edition.ts";
import { type Hono } from "hono";
import { ID_RE, toB64url, utf8 } from "@cap/core/encoding";
import { SALT_BYTES } from "@cap/core/params";
import { POLICY } from "../config.ts";
import { CAP_VERSION } from "../version.ts";
import { MIN_APP, updateRequired, LATEST_APP, newerApp } from "../appversion.ts";
import { fakePrelogin, preloginAnswer } from "../prelogin.ts";
import { b64Bytes, currentAuthHash, isBlob, normEmail, sha256Hex } from "../util.ts";
import { claimTicketForSignup, ssoTicketOf } from "./sso.ts";
import { scimAllows } from "./scim.ts";
import { noticeTakenSignup, sendEmailLink, turnstileOk } from "../emailcheck.ts";
import { type App, audit, type C, inviteCodeOf, ipOf, json, kdfOf, ONION_IP, overLimit, parseKdf, perIpKey } from "../http.ts";

/**
 * Sign-up asks for Turnstile (SIGNUP=open with the keys), except through the onion relay: the widget is
 * registered for the vault's own host name, so on vault.<onion> it can never pass (SEC-003, Tor). There
 * the shared `reg:onion` limit and the email check are the guard.
 */
const turnstileOn = (c: C) => {
  const cfg = c.get("cfg");
  return cfg.signup === "open" && !!cfg.turnstile && ipOf(c) !== ONION_IP;
};

/**
 * The personal vault of a just-inserted account: id = account id, key = its VK.
 * Both statements are no-ops unless this request created the account row; the
 * membership goes only into a personal vault created with it.
 */
function personalVault(c: C, accountId: string, now: number) {
  return [
    c.env.DB.prepare(
      "INSERT OR IGNORE INTO vault (id, kind, created_at) SELECT id, 'personal', created_at FROM account WHERE id = ? AND created_at = ?",
    ).bind(accountId, now),
    c.env.DB.prepare(
      `INSERT OR IGNORE INTO vault_member (vault_id, account_id, role, wrapped_vault_key, created_at)
       SELECT a.id, a.id, 'owner', NULL, a.created_at FROM account a JOIN vault v ON v.id = a.id AND v.kind = 'personal' AND v.created_at = a.created_at
       WHERE a.id = ? AND a.created_at = ?`,
    ).bind(accountId, now),
  ];
}

export function authRoutes(app: Hono<App>) {
  app.get("/api/health", (c) => {
    const cfg = c.get("cfg");
    return c.json({
      ok: true,
      name: cfg.appName,
      signup: cfg.signup,
      aliases: cfg.aliasDomain !== "",
      sso: { on: !!cfg.sso, required: !!cfg.sso?.required },
      turnstile: turnstileOn(c),
      // where the check is framed from ("" = this origin), MASVS-PLATFORM-2
      ...(turnstileOn(c) && cfg.turnstile?.origin ? { turnstile_origin: cfg.turnstile.origin } : {}),
      email_verify: cfg.verifyEmail,
      // World ID is set up here: an app built for this server lets its copy of the vault reach World's bridge (src/cspweb.ts, #2473)
      ...(cfg.worldId ? { worldid: true } : {}),
      version: CAP_VERSION,
      // MASVS-CODE-2 (#1518): the oldest phone apps served, and (for an older app) what to update
      min_app: MIN_APP,
      update: updateRequired(c.req.header("user-agent") ?? ""),
      // #3367: the newest versions people can get, and (for an app older than that) one line to show. Refuses nothing.
      latest: LATEST_APP,
      newer: newerApp(c.req.header("user-agent") ?? ""),
    });
  });

  app.post("/api/prelogin", async (c) => {
    const b = await json(c);
    const email = normEmail(b?.email);
    if (await overLimit(c, await perIpKey(c, "pre", email ?? ""), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    if (!email) return c.json({ error: "invalid email" }, 400);
    // The fake answer is computed on every request so the work does not depend on
    // whether the account exists; unknown emails get it. See prelogin.ts.
    const [row, fake] = await Promise.all([
      c.env.DB.prepare("SELECT salt, kdf_m, kdf_t, kdf_p, device_key FROM account WHERE email = ?")
        .bind(email)
        .first<{ salt: string; kdf_m: number; kdf_t: number; kdf_p: number; device_key: number }>(),
      fakePrelogin(c.get("cfg").pepper, email),
    ]);
    return c.json(row ? preloginAnswer(row.salt, kdfOf(row), row.device_key === 1) : fake);
  });

  app.post("/api/register", async (c) => {
    const cfg = c.get("cfg");
    if (cfg.signup === "closed") return c.json({ error: "signup is closed" }, 403);
    if (await overLimit(c, `reg:${ipOf(c)}`, POLICY.registerMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const b = await json(c);
    // SIGNUP=invite: a well-formed code is required before anything else is looked at.
    // SIGNUP=open also takes an operator's invite (minted with ADMIN_TOKEN, one use, with a TTL) in place of
    // Turnstile: it stands for the check, so it must be live before anything else is looked at. A code that
    // is sent but not live is refused outright, never passed on to the Turnstile path.
    const invite = cfg.signup === "invite" || (cfg.signup === "open" && b?.invite != null) ? inviteCodeOf(b?.invite) : null;
    if ((cfg.signup === "invite" || cfg.signup === "open") && b?.invite != null && !invite) return c.json({ error: "invalid invite" }, 403);
    if (cfg.signup === "invite" && !invite) return c.json({ error: "invalid invite" }, 403);
    if (cfg.signup === "open" && invite) {
      const live = await c.env.DB.prepare("SELECT 1 AS x FROM invite WHERE code_hash = ? AND used_at IS NULL AND COALESCE(expires_at, created_at + ?) > ?")
        .bind(await sha256Hex(utf8(invite)), POLICY.inviteMaxTtlSeconds * 1000, Date.now())
        .first();
      if (!live) {
        await audit(c, null, "register_invite_fail");
        return c.json({ error: "invalid invite" }, 403);
      }
    }
    // Open sign-up behind Turnstile (unless an operator's invite stands for it): checked before anything heavy.
    if (!invite && turnstileOn(c) && !(await turnstileOk(cfg, b?.turnstile, ipOf(c)))) {
      await audit(c, null, "register_turnstile_fail");
      return c.json({ error: "turnstile failed" }, 403);
    }
    // SIGNUP=sso: the identity provider's ticket for this email, spent with the insert.
    const ticket = cfg.signup === "sso" ? ssoTicketOf(b?.sso_ticket) : null;
    if (cfg.signup === "sso" && !ticket) return c.json({ error: "sso required" }, 403);
    const email = normEmail(b?.email);
    const accountId = typeof b?.account_id === "string" && ID_RE.test(b.account_id) ? b.account_id : null;
    const salt = b64Bytes(b?.salt, SALT_BYTES);
    const kdf = parseKdf(b?.kdf);
    const ak = b64Bytes(b?.ak, 32);
    const recovery = b?.recovery_wrapped_vk ?? null;
    const rak = b?.recovery_auth == null ? null : b64Bytes(b.recovery_auth, 32);
    // Recovery is all or nothing: both the wrapped VK and the auth key, or neither.
    const recoveryOk = recovery === null ? b?.recovery_auth == null : isBlob(recovery, 128) && rak !== null;
    // device_key (audit T-12): the client mixed a device key into AK and KEK (new web accounts do by default)
    if (b?.device_key !== undefined && typeof b.device_key !== "boolean") return c.json({ error: "invalid request" }, 400);
    const deviceKey = b?.device_key === true ? 1 : 0;
    if (!email || !accountId || !salt || !kdf || !ak || !isBlob(b?.wrapped_vk, 128) || !recoveryOk) {
      return c.json({ error: "invalid request" }, 400);
    }
    // SCIM on: only people the company's directory lists may create an account.
    if (!(await scimAllows(c, email))) {
      await audit(c, null, "register_not_provisioned");
      return c.json({ error: "not provisioned" }, 403);
    }
    const now = Date.now();
    // Open sign-up with EMAIL_VERIFY=1 starts unproven; an invite or SSO already vouches for the address.
    const proven = !invite && !ticket && cfg.verifyEmail ? null : now;
    const values = [
      accountId, email, kdf.m, kdf.t, kdf.p, toB64url(salt), await currentAuthHash(cfg, ak), b!.wrapped_vk as string,
      recovery, rak ? await currentAuthHash(cfg, rak) : null, now, proven, cfg.pepperVer, cfg.pepperVer, deviceKey,
    ];
    const cols = "(id, email, kdf_m, kdf_t, kdf_p, salt, auth_hash, wrapped_vk, recovery_wrapped_vk, recovery_auth_hash, created_at, email_verified_at, pepper_ver, recovery_pepper_ver, device_key)";

    // The account id is also its personal vault's id: it must not name an existing vault.
    if (await c.env.DB.prepare("SELECT 1 AS x FROM vault WHERE id = ?").bind(accountId).first()) {
      return c.json({ error: "account already exists" }, 409);
    }

    if (!invite && !ticket) {
      // EMAIL_VERIFY=1 (監査 T-08): a taken address gets the same 201 as a new one, so sign-up does not tell
      // who has an account; its owner gets a mail instead. authHash above already ran on both paths.
      // Without the email check (self-hosted) there is no mail to point to, so it stays a plain 409.
      const taken = async () => {
        if (!cfg.verifyEmail) return c.json({ error: "account already exists" }, 409);
        await noticeTakenSignup(c, email);
        await audit(c, null, "register_taken");
        return c.json({ account_id: accountId, email_check: "sent" }, 201);
      };
      if (cfg.verifyEmail && (await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE email = ?").bind(email).first())) return taken();
      const [res] = await c.env.DB.batch([
        c.env.DB.prepare(`INSERT INTO account ${cols} VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`).bind(...values),
        ...personalVault(c, accountId, now),
      ]);
      if (!res!.meta.changes) {
        // lost a race for the address (or, astronomically unlikely, the random id): same answer as above
        const sameEmail = await c.env.DB.prepare("SELECT 1 AS x FROM account WHERE email = ? AND id <> ?").bind(email, accountId).first();
        return sameEmail ? taken() : c.json({ error: "account already exists" }, 409);
      }
      await edition.afterRegister?.(c.env.DB, cfg, accountId, now);
      await audit(c, accountId, "register");
      if (proven === null) {
        const sent = await sendEmailLink(c, accountId, true);
        return c.json({ account_id: accountId, email_check: sent === "sent" ? "sent" : "failed" }, 201);
      }
      return c.json({ account_id: accountId }, 201);
    }

    // Consume the invite (or SSO ticket) and create the account in one D1 batch
    // (a single transaction): claim it, then insert the account only if this
    // request holds the claim. A plain INSERT (no ON CONFLICT) makes a duplicate
    // email or id abort the whole batch, which also releases the claim.
    const claim = invite
      ? {
          stmt: c.env.DB.prepare(
            `UPDATE invite SET used_at = ?1, used_by = ?2
             WHERE code_hash = ?3 AND used_at IS NULL AND COALESCE(expires_at, created_at + ?4) > ?1`,
          ).bind(now, accountId, await sha256Hex(utf8(invite)), POLICY.inviteMaxTtlSeconds * 1000),
          held: "EXISTS (SELECT 1 FROM invite WHERE code_hash = ? AND used_by = ? AND used_at = ?)",
          hash: await sha256Hex(utf8(invite)),
          by: accountId,
        }
      : {
          stmt: await claimTicketForSignup(c, ticket!, email, accountId, now),
          held: "EXISTS (SELECT 1 FROM sso_ticket WHERE ticket_hash = ? AND used_by = ? AND used_at = ?)",
          hash: await sha256Hex(utf8(ticket!)),
          by: `register:${accountId}`,
        };
    let created: boolean;
    try {
      const [, ins] = await c.env.DB.batch([
        claim.stmt,
        c.env.DB.prepare(`INSERT INTO account ${cols} SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ${claim.held}`).bind(
          ...values,
          claim.hash,
          claim.by,
          now,
        ),
        ...personalVault(c, accountId, now),
      ]);
      created = !!ins?.meta.changes;
    } catch (e) {
      if (/UNIQUE|constraint/i.test(String((e as Error)?.message ?? e))) return c.json({ error: "account already exists" }, 409);
      throw e;
    }
    if (!created) {
      await audit(c, null, invite ? "register_invite_fail" : "register_sso_fail");
      return invite ? c.json({ error: "invalid invite" }, 403) : c.json({ error: "sso required" }, 403);
    }
    await edition.afterRegister?.(c.env.DB, cfg, accountId, now);
    await audit(c, accountId, "register");
    return c.json({ account_id: accountId }, 201);
  });
}
