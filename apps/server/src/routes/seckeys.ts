// ---------- security keys: the second step of a master-password sign-in ----------
// An account with at least one security key, or an authenticator app (../second.ts), does not get
// a session from POST /api/login alone. The answer is
// { second_factor: { challenge_id, kinds, options?, approve_url } } (kinds: "security_key", "totp",
// "backup"; options only with a key) and the sign-in is finished by one of:
//   - POST /api/login/2fa { challenge_id, credential }   the web vault, which can talk to the key
//   - POST /api/login/2fa { challenge_id, kind: "totp" | "backup", code }   a code from the app, or a backup code
//   - the CLI and the extension cannot (the key is bound to this site), so they
//     show a link to /#approve=<challenge_id>. The owner opens it, sees which
//     device and address is signing in, touches the key there
//     (POST /api/login/2fa/:id/approve), and the CLI or extension collects the
//     session with POST /api/login/2fa { challenge_id } (no credential = poll).
//     The approve page also takes a code from the app or a backup code.
// A pending sign-in lives 5 minutes, is used once and is dropped after 5 wrong
// answers. Adding or removing a key needs the master password (AK) again, so a
// stolen session alone cannot switch the second step off or lock the owner out.
// Signing in with a passkey skips the second step (it is already two factors);
// the recovery-code reset removes the keys (it is the way back when a key is lost).

import { notifyAccount } from "../notify.ts";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY, relyingParty } from "../config.ts";
import { authHash, b64Bytes, constantTimeEqual, randomToken } from "../util.ts";
import { type App, audit, type C, ipOf, isDisabled, isLimited, json, loginKeys, newSession, overLimit, perIpKey, recordFailure, requireSession, unauthorized } from "../http.ts";
import { checkTotp, codeKinds, dropBackupIfAlone, useBackup } from "../second.ts";

const MAX_KEYS = 10;
const MAX_FAILS = 5;
/** polls of a pending sign-in allowed per ip per window (every 2 s for 5 minutes is 150) */
const POLL_MAX_PER_IP = 400;
const ID_RE = /^[A-Za-z0-9_-]{43}$/;

type KeyRow = { credential_id: string; public_key: string; sign_count: number };
type Pending = { id: string; account_id: string; challenge: string; ip: string | null; ua: string | null; created_at: number; expires_at: number; approved_at: number | null; fails: number };

async function keysOf(c: C, accountId: string): Promise<KeyRow[]> {
  const { results } = await c.env.DB.prepare("SELECT credential_id, public_key, sign_count FROM security_key WHERE account_id = ?").bind(accountId).all<KeyRow>();
  return results;
}

/**
 * Called by POST /api/login after the master password was right. Null when the
 * account has no security key (the caller hands out the session), else the
 * body that asks for the key.
 */
export async function startSecondStep(c: C, accountId: string, now: number): Promise<Record<string, unknown> | null> {
  const keys = await keysOf(c, accountId);
  const codes = await codeKinds(c, accountId);
  if (!keys.length && !codes.totp) return null;
  const rp = relyingParty(c.get("cfg"), c.req.url);
  const options = keys.length
    ? await generateAuthenticationOptions({
        rpID: rp.rpID,
        allowCredentials: keys.map((k) => ({ id: k.credential_id })),
        userVerification: "discouraged",
      })
    : null;
  const kinds = [...(keys.length ? ["security_key"] : []), ...(codes.totp ? ["totp"] : []), ...(codes.backup ? ["backup"] : [])];
  const id = toB64url(randomToken());
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM login_pending WHERE expires_at < ?").bind(now),
    c.env.DB.prepare("INSERT INTO login_pending (id, account_id, challenge, ip, ua, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(
      id, accountId, options?.challenge ?? toB64url(randomToken()), ipOf(c), (c.req.header("user-agent") ?? "").slice(0, 200), now, now + POLICY.challengeMs,
    ),
  ]);
  await audit(c, accountId, "login_second_step");
  return { second_factor: { challenge_id: id, kinds, ...(options ? { options } : {}), approve_url: `${rp.origin}/#approve=${id}` } };
}

async function pendingOf(c: C, id: unknown): Promise<Pending | null> {
  if (typeof id !== "string" || !ID_RE.test(id)) return null;
  const row = await c.env.DB.prepare("SELECT * FROM login_pending WHERE id = ?").bind(id).first<Pending>();
  return row && row.expires_at >= Date.now() ? row : null;
}

/** Checks a key's signature for the pending sign-in. Counts a wrong answer (and drops the row after MAX_FAILS). */
async function verifyKey(c: C, p: Pending, credential: unknown): Promise<boolean> {
  const rp = relyingParty(c.get("cfg"), c.req.url);
  const credId = typeof (credential as { id?: unknown } | null)?.id === "string" ? (credential as { id: string }).id : "";
  const key = credId
    ? await c.env.DB.prepare("SELECT credential_id, public_key, sign_count FROM security_key WHERE credential_id = ? AND account_id = ?").bind(credId, p.account_id).first<KeyRow>()
    : null;
  let v = null;
  if (key) {
    try {
      v = await verifyAuthenticationResponse({
        response: credential as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
        expectedChallenge: p.challenge,
        expectedOrigin: rp.origin,
        expectedRPID: rp.rpID,
        credential: { id: key.credential_id, publicKey: fromB64url(key.public_key), counter: key.sign_count },
        requireUserVerification: false,
      });
    } catch {
      v = null;
    }
  }
  if (!key || !v?.verified) {
    await c.env.DB.prepare(p.fails + 1 >= MAX_FAILS ? "DELETE FROM login_pending WHERE id = ?" : "UPDATE login_pending SET fails = fails + 1 WHERE id = ?").bind(p.id).run();
    await audit(c, p.account_id, "login_key_fail");
    return false;
  }
  await c.env.DB.prepare("UPDATE security_key SET sign_count = ?, last_used_at = ? WHERE credential_id = ?").bind(v.authenticationInfo.newCounter, Date.now(), key.credential_id).run();
  return true;
}

/** A code from the authenticator app or a backup code for the pending sign-in. Counts a wrong answer like verifyKey. */
async function verifyCode(c: C, p: Pending, kind: unknown, code: unknown): Promise<boolean> {
  const ok = kind === "totp" ? await checkTotp(c, p.account_id, code) : kind === "backup" ? await useBackup(c, p.account_id, code) : false;
  if (!ok) {
    await c.env.DB.prepare(p.fails + 1 >= MAX_FAILS ? "DELETE FROM login_pending WHERE id = ?" : "UPDATE login_pending SET fails = fails + 1 WHERE id = ?").bind(p.id).run();
    await audit(c, p.account_id, kind === "backup" ? "login_backup_fail" : "login_totp_fail");
    return false;
  }
  await audit(c, p.account_id, kind === "backup" ? "login_backup_used" : "login_totp");
  return true;
}

/** A key's signature, or a code (body.kind = "totp" | "backup"). */
const verifyAnswer = (c: C, p: Pending, b: Record<string, unknown> | null) =>
  b?.kind === "totp" || b?.kind === "backup" ? verifyCode(c, p, b.kind, b.code) : verifyKey(c, p, b?.credential);

/** Ends the pending sign-in with a session. The row is deleted first, so two callers cannot both get one. */
async function finish(c: C, p: Pending, now: number): Promise<Response> {
  const gone = await c.env.DB.prepare("DELETE FROM login_pending WHERE id = ? RETURNING account_id").bind(p.id).first<{ account_id: string }>();
  if (!gone) return c.json({ error: "challenge expired" }, 400);
  const acct = await c.env.DB.prepare("SELECT email, wrapped_vk FROM account WHERE id = ?").bind(p.account_id).first<{ email: string; wrapped_vk: string }>();
  if (!acct) return c.json({ error: "challenge expired" }, 400);
  if (await isDisabled(c, p.account_id)) return c.json({ error: "account disabled" }, 403);
  const keys = await loginKeys(acct.email, ipOf(c));
  await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
  await audit(c, p.account_id, "login");
  return c.json({ ...(await newSession(c, p.account_id, now)), account_id: p.account_id, wrapped_vk: acct.wrapped_vk });
}

/** The master password check for adding and removing keys. Null when right, else the response. */
export async function needPassword(c: C, accountId: string, ak: Uint8Array | null, kind: string): Promise<Response | null> {
  if (!ak) return c.json({ error: "invalid request" }, 400);
  const row = await c.env.DB.prepare("SELECT auth_hash FROM account WHERE id = ?").bind(accountId).first<{ auth_hash: string }>();
  if (!row) return unauthorized(c);
  if (!constantTimeEqual(await authHash(ak, c.get("cfg").pepper), row.auth_hash)) {
    await audit(c, accountId, `${kind}_fail`);
    return c.json({ error: "invalid credentials" }, 403);
  }
  return null;
}

/** The login rate-limit keys (email + ip, and ip) of the account a pending sign-in belongs to. */
async function limitKeys(c: C, p: Pending): Promise<[string, number][]> {
  const a = await c.env.DB.prepare("SELECT email FROM account WHERE id = ?").bind(p.account_id).first<{ email: string }>();
  return loginKeys(a?.email ?? p.account_id, ipOf(c));
}

export function securityKeyRoutes(app: Hono<App>) {
  // ----- finishing a sign-in -----
  app.post("/api/login/2fa", async (c) => {
    const b = await json(c);
    const now = Date.now();
    if (b?.credential === undefined && b?.kind === undefined) {
      // poll (CLI / extension): the key was touched in a browser, or not yet
      if (await overLimit(c, await perIpKey(c, "poll", String(b?.challenge_id ?? "")), POLL_MAX_PER_IP)) return c.json({ error: "too many requests" }, 429);
      const p = await pendingOf(c, b?.challenge_id);
      if (!p) return c.json({ error: "challenge expired" }, 400);
      if (!p.approved_at) return c.json({ pending: true }, 202);
      return finish(c, p, now);
    }
    const p = await pendingOf(c, b?.challenge_id);
    if (!p) return c.json({ error: "challenge expired" }, 400);
    const keys = await limitKeys(c, p);
    if (await isLimited(c.env.DB, keys, now)) return c.json({ error: "too many attempts" }, 429);
    if (!(await verifyAnswer(c, p, b))) {
      await recordFailure(c.env.DB, keys, now);
      return c.json({ error: "invalid credentials" }, 401);
    }
    return finish(c, p, now);
  });

  // what the approve page shows before the owner touches the key
  app.get("/api/login/2fa/:id", async (c) => {
    if (await overLimit(c, await perIpKey(c, "pre", c.req.param("id")), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const p = await pendingOf(c, c.req.param("id"));
    if (!p || p.approved_at) return c.json({ error: "challenge expired" }, 404);
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const keys = await keysOf(c, p.account_id);
    const codes = await codeKinds(c, p.account_id);
    const options = keys.length
      ? await generateAuthenticationOptions({
          rpID: rp.rpID,
          challenge: fromB64url(p.challenge),
          allowCredentials: keys.map((k) => ({ id: k.credential_id })),
          userVerification: "discouraged",
        })
      : null;
    const kinds = [...(keys.length ? ["security_key"] : []), ...(codes.totp ? ["totp"] : []), ...(codes.backup ? ["backup"] : [])];
    return c.json({ ip: p.ip, ua: p.ua, created_at: p.created_at, expires_at: p.expires_at, kinds, ...(options ? { options } : {}) });
  });

  app.post("/api/login/2fa/:id/approve", async (c) => {
    const now = Date.now();
    const p = await pendingOf(c, c.req.param("id"));
    if (!p || p.approved_at) return c.json({ error: "challenge expired" }, 404);
    const keys = await limitKeys(c, p);
    if (await isLimited(c.env.DB, keys, now)) return c.json({ error: "too many attempts" }, 429);
    if (!(await verifyAnswer(c, p, await json(c)))) {
      await recordFailure(c.env.DB, keys, now);
      return c.json({ error: "invalid credentials" }, 401);
    }
    const res = await c.env.DB.prepare("UPDATE login_pending SET approved_at = ? WHERE id = ? AND approved_at IS NULL").bind(now, p.id).run();
    if (!res.meta.changes) return c.json({ error: "challenge expired" }, 404);
    await audit(c, p.account_id, "login_key_approve");
    return c.json({ ok: true });
  });

  // ----- managing the keys -----
  app.get("/api/security-keys", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT credential_id, name, created_at, last_used_at FROM security_key WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ credential_id: string; name: string; created_at: number; last_used_at: number | null }>();
    return c.json({ keys: results.map((r) => ({ id: r.credential_id, name: r.name, created_at: r.created_at, last_used_at: r.last_used_at })) });
  });

  app.post("/api/security-keys/options", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "security_key_add");
    if (bad) return bad;
    const acct = await c.env.DB.prepare("SELECT email FROM account WHERE id = ?").bind(s.accountId).first<{ email: string }>();
    if (!acct) return unauthorized(c);
    const existing = await keysOf(c, s.accountId);
    if (existing.length >= MAX_KEYS) return c.json({ error: "too many security keys" }, 400);
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const options = await generateRegistrationOptions({
      rpName: rp.name,
      rpID: rp.rpID,
      userName: acct.email,
      userID: utf8(s.accountId),
      attestationType: "none",
      excludeCredentials: existing.map((k) => ({ id: k.credential_id })),
      authenticatorSelection: { residentKey: "discouraged", userVerification: "discouraged" },
    });
    const id = toB64url(randomToken());
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(now),
      c.env.DB.prepare("INSERT INTO webauthn_challenge (id, kind, account_id, email, challenge, prf_salts, expires_at) VALUES (?, 'security_key', ?, NULL, ?, '{}', ?)").bind(
        id, s.accountId, options.challenge, now + POLICY.challengeMs,
      ),
    ]);
    return c.json({ challenge_id: id, options });
  });

  app.post("/api/security-keys", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const name = typeof b?.name === "string" ? b.name.trim().slice(0, 60) : "";
    if (!name || !b?.credential || typeof b.credential !== "object") return c.json({ error: "invalid request" }, 400);
    const chId = typeof b.challenge_id === "string" && ID_RE.test(b.challenge_id) ? b.challenge_id : "";
    const ch = await c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE id = ? AND kind = 'security_key' RETURNING account_id, challenge, expires_at")
      .bind(chId)
      .first<{ account_id: string; challenge: string; expires_at: number }>();
    if (!ch || ch.account_id !== s.accountId || ch.expires_at < Date.now()) return c.json({ error: "challenge expired" }, 400);
    if ((await keysOf(c, s.accountId)).length >= MAX_KEYS) return c.json({ error: "too many security keys" }, 400);
    const rp = relyingParty(c.get("cfg"), c.req.url);
    let v;
    try {
      v = await verifyRegistrationResponse({
        response: b.credential as Parameters<typeof verifyRegistrationResponse>[0]["response"],
        expectedChallenge: ch.challenge,
        expectedOrigin: rp.origin,
        expectedRPID: rp.rpID,
        requireUserVerification: false,
      });
    } catch {
      v = null;
    }
    if (!v?.verified) {
      await audit(c, s.accountId, "security_key_add_fail");
      return c.json({ error: "security key verification failed" }, 400);
    }
    const cred = v.registrationInfo.credential;
    const res = await c.env.DB.prepare(
      "INSERT INTO security_key (credential_id, account_id, public_key, sign_count, name, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
      .bind(cred.id, s.accountId, toB64url(cred.publicKey), cred.counter, name, Date.now())
      .run();
    if (!res.meta.changes) return c.json({ error: "security key already registered" }, 409);
    await audit(c, s.accountId, "security_key_add");
    await notifyAccount(c, s.accountId, "security_key_add");
    return c.json({ id: cred.id }, 201);
  });

  app.post("/api/security-keys/:id/remove", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "security_key_remove");
    if (bad) return bad;
    const res = await c.env.DB.prepare("DELETE FROM security_key WHERE account_id = ? AND credential_id = ?").bind(s.accountId, c.req.param("id")).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await dropBackupIfAlone(c, s.accountId);
    await audit(c, s.accountId, "security_key_remove");
    await notifyAccount(c, s.accountId, "security_key_remove");
    return c.json({ ok: true });
  });
}
