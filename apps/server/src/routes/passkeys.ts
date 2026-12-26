// ---------- passkeys (WebAuthn PRF) ----------
// The server verifies WebAuthn signatures and stores the PRF-wrapped VK. It
// never sees the PRF output, so a passkey row alone cannot decrypt anything.

import { askTransports, fakeTransports, reportedTransports, type Transport } from "../transports.ts";
import { notifyAccount } from "../notify.ts";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY, relyingParty } from "../config.ts";
import { b64Bytes, hmacSha256, isBlob, normEmail, randomToken } from "../util.ts";
import { withFirst } from "../first.ts";
import { type App, audit, type C, claimAttempt, failAttempt, ipOf, isDisabled, json, kdfOf, loginKeys, newSession, overLimit, perIpKey, requireSession, sessionKeyOf, tooManyAttempts, unauthorized } from "../http.ts";
import { needPassword } from "./seckeys.ts";
import { KEY_ONLY_MIN_KEYS, wouldBreakKeyOnly } from "./keyonly.ts";
import { isWrapId, keyPinSecret, keyPinUsed, newKeyPinWrap } from "./keypin.ts";

const PRF_SALT_BYTES = 32;

/** What may unlock the vault: this device's own authenticator, or a removable security key (YubiKey). */
export type PasskeyKind = "platform" | "security_key";
export const passkeyTransports = reportedTransports;

/**
 * #1655: a security key is a roaming authenticator that is reached over USB, NFC or Bluetooth.
 * A phone reached with a QR code (hybrid) or the device's own authenticator (internal) is not one.
 */
export function passkeyKind(attachment: unknown, transports: string[]): PasskeyKind {
  if (attachment === "platform") return "platform";
  if (transports.includes("internal") || transports.includes("hybrid")) return "platform";
  return transports.some((t) => t === "usb" || t === "nfc" || t === "ble") ? "security_key" : "platform";
}

export async function saveChallenge(c: C, kind: "register" | "login" | "keypin", challenge: string, accountId: string | null, email: string | null, prfSalts: Record<string, string>) {
  const id = toB64url(randomToken());
  const now = Date.now();
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(now),
    c.env.DB.prepare(
      "INSERT INTO webauthn_challenge (id, kind, account_id, email, challenge, prf_salts, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).bind(id, kind, accountId, email, challenge, JSON.stringify(prfSalts), now + POLICY.challengeMs),
  ]);
  return id;
}

/** One-time: the row is deleted as it is read. */
export async function takeChallenge(c: C, id: unknown, kind: "register" | "login" | "keypin") {
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(id)) return null;
  const row = await c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE id = ? AND kind = ? RETURNING account_id, email, challenge, prf_salts, expires_at")
    .bind(id, kind)
    .first<{ account_id: string | null; email: string | null; challenge: string; prf_salts: string; expires_at: number }>();
  if (!row || row.expires_at < Date.now()) return null;
  return { ...row, prfSalts: JSON.parse(row.prf_salts) as Record<string, string> };
}

const randomB64 = (n: number) => {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return toB64url(b);
};

export function passkeyRoutes(app: Hono<App>) {
  // Adding or removing a passkey changes what can unlock the vault, so the session alone is not
  // enough: each step asks for the master password again (ak, as for security keys). A stolen
  // session token cannot plant its own passkey or drop the owner's (audit T-04).
  app.post("/api/passkeys/register/options", requireSession, async (c) => {
    const s = c.get("session");
    const body = await json(c);
    const bad = await needPassword(c, s.accountId, b64Bytes(body?.ak, 32), "passkey_add");
    if (bad) return bad;
    // #1655: "security_key" asks the browser for a removable key (YubiKey) instead of this device's own authenticator
    const securityKey = body?.kind === "security_key";
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const acct = await c.env.DB.prepare("SELECT email FROM account WHERE id = ?").bind(s.accountId).first<{ email: string }>();
    if (!acct) return unauthorized(c);
    const { results: existing } = await c.env.DB.prepare("SELECT credential_id FROM passkey WHERE account_id = ?")
      .bind(s.accountId)
      .all<{ credential_id: string }>();
    if (existing.length >= POLICY.maxPasskeysPerAccount) return c.json({ error: "too many passkeys" }, 400);
    const prfSalt = randomB64(PRF_SALT_BYTES);
    const options = await generateRegistrationOptions({
      rpName: rp.name,
      rpID: rp.rpID,
      userName: acct.email,
      userID: utf8(s.accountId),
      attestationType: "none",
      excludeCredentials: existing.map((r) => ({ id: r.credential_id })),
      authenticatorSelection: securityKey
        ? { authenticatorAttachment: "cross-platform", residentKey: "preferred", userVerification: "required" }
        : { residentKey: "preferred", userVerification: "required" },
      ...(securityKey ? { preferredAuthenticatorType: "securityKey" as const } : {}),
    });
    // The client adds the PRF extension itself from prf_salts (it needs bytes, not JSON).
    const id = await saveChallenge(c, "register", options.challenge, s.accountId, null, { "": prfSalt });
    return c.json({ challenge_id: id, options, prf_salts: { "": prfSalt } });
  });

  app.post("/api/passkeys/register/verify", requireSession, async (c) => {
    const s = c.get("session");
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const b = await json(c);
    const bad = await needPassword(c, s.accountId, b64Bytes(b?.ak, 32), "passkey_add");
    if (bad) return bad;
    const ch = await takeChallenge(c, b?.challenge_id, "register");
    if (!ch || ch.account_id !== s.accountId) return c.json({ error: "challenge expired" }, 400);
    if (!isBlob(b?.wrapped_vk, 128) || !b?.credential || typeof b.credential !== "object") return c.json({ error: "invalid request" }, 400);
    let v;
    try {
      v = await verifyRegistrationResponse({
        response: b.credential as Parameters<typeof verifyRegistrationResponse>[0]["response"],
        expectedChallenge: ch.challenge,
        expectedOrigin: rp.origin,
        expectedRPID: rp.rpID,
        requireUserVerification: true,
      });
    } catch {
      v = null;
    }
    if (!v?.verified) {
      await audit(c, s.accountId, "passkey_add_fail");
      return c.json({ error: "passkey verification failed" }, 400);
    }
    const cred = v.registrationInfo.credential;
    const reported = b.credential as { authenticatorAttachment?: unknown; response?: { transports?: unknown } };
    const transports = passkeyTransports(reported.response?.transports);
    const kind = passkeyKind(reported.authenticatorAttachment, transports);
    const res = await c.env.DB.prepare(
      `INSERT INTO passkey (credential_id, account_id, public_key, sign_count, prf_salt, wrapped_vk, created_at, kind, transports)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
    )
      .bind(cred.id, s.accountId, toB64url(cred.publicKey), cred.counter, ch.prfSalts[""]!, b.wrapped_vk as string, Date.now(), kind, transports.length ? JSON.stringify(transports) : "")
      .run();
    if (!res.meta.changes) return c.json({ error: "passkey already registered" }, 409);
    await audit(c, s.accountId, "passkey_add");
    await notifyAccount(c, s.accountId, "passkey_add");
    return c.json({ id: cred.id, kind }, 201);
  });

  app.get("/api/passkeys", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT credential_id, created_at, kind, transports FROM passkey WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ credential_id: string; created_at: number; kind: string; transports: string }>();
    return c.json({
      passkeys: results.map((r) => ({
        id: r.credential_id,
        created_at: r.created_at,
        kind: r.kind === "security_key" ? "security_key" : "platform",
        transports: r.transports ? passkeyTransports(JSON.parse(r.transports)) : [],
      })),
    });
  });

  app.delete("/api/passkeys/:id", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "passkey_remove");
    if (bad) return bad;
    // #1656: a key-only account keeps two security keys: add the new key first, then remove the old one
    if (await wouldBreakKeyOnly(c, s.accountId, c.req.param("id"))) {
      return c.json({ error: `key-only mode needs ${KEY_ONLY_MIN_KEYS} security keys: add another key before removing this one`, key_only: true }, 409);
    }
    // the count is checked again in the delete itself (two removals at once cannot both pass)
    const res = await c.env.DB.prepare(
      `DELETE FROM passkey WHERE account_id = ?1 AND credential_id = ?2 AND NOT (
         kind = 'security_key' AND (SELECT key_only FROM account WHERE id = ?1) = 1
         AND (SELECT COUNT(*) FROM passkey WHERE account_id = ?1 AND kind = 'security_key') - 1 < ?3)`,
    )
      .bind(s.accountId, c.req.param("id"), KEY_ONLY_MIN_KEYS)
      .run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "passkey_remove");
    await notifyAccount(c, s.accountId, "passkey_remove");
    return c.json({ ok: true });
  });

  app.post("/api/passkey/login/options", async (c) => {
    const cfg = c.get("cfg");
    // with company sign-in required, every sign-in goes through the identity provider (password + ticket)
    if (cfg.sso?.required) return c.json({ error: "sso required" }, 403);
    const ob = await json(c);
    const email = normEmail(ob?.email);
    if (await overLimit(c, await perIpKey(c, "pre", email ?? ""), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    if (!email) return c.json({ error: "invalid email" }, 400);
    const rp = relyingParty(cfg, c.req.url);
    const { results } = await c.env.DB.prepare(
      "SELECT p.credential_id, p.prf_salt, p.transports FROM passkey p JOIN account a ON a.id = p.account_id WHERE a.email = ?",
    )
      .bind(email)
      .all<{ credential_id: string; prf_salt: string; transports: string }>();
    const salts: Record<string, string> = {};
    const reach: Record<string, Transport[]> = {};
    for (const r of results) {
      salts[r.credential_id] = r.prf_salt;
      reach[r.credential_id] = askTransports(r.transports);
    }
    if (!results.length) {
      // Unknown email or no passkey: a stable fake credential, so the answer has the same shape.
      const fake = await hmacSha256(cfg.pepper, utf8(`passkey|${email}`));
      const id = toB64url(fake.subarray(0, 16));
      salts[id] = toB64url(fake.subarray(16));
      // its own HMAC: a rule between the id and the transports would tell the made-up one from a real one
      reach[id] = fakeTransports((await hmacSha256(cfg.pepper, utf8(`passkey-transports|${email}`)))[0]!);
    }
    const options = await generateAuthenticationOptions({
      rpID: rp.rpID,
      allowCredentials: Object.keys(salts).map((id) => ({ id, transports: reach[id]! })),
      // #3506: a device holding a wrap for "PIN not required" asks for a touch without the PIN. Asking says nothing
      // about the account: whether it is accepted is decided in /api/passkey/login (keypin.ts)
      userVerification: ob?.pinless === true ? "discouraged" : "required",
    });
    const id = await saveChallenge(c, "login", options.challenge, null, email, salts);
    return c.json({ challenge_id: id, options, prf_salts: salts });
  });

  app.post("/api/passkey/login", async (c) => {
    const cfg = c.get("cfg");
    // with company sign-in required, every sign-in goes through the identity provider (password + ticket)
    if (cfg.sso?.required) return c.json({ error: "sso required" }, 403);
    const rp = relyingParty(cfg, c.req.url);
    const b = await json(c);
    const sk = await sessionKeyOf(c);
    if (sk instanceof Response) return sk;
    const ch = await takeChallenge(c, b?.challenge_id, "login");
    if (!ch?.email) return c.json({ error: "challenge expired" }, 400);
    const cred = b?.credential as { id?: unknown } | undefined;
    const credId = typeof cred?.id === "string" ? cred.id : "";
    const now = Date.now();
    const keys = await loginKeys(ch.email, ipOf(c));
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);

    const row =
      credId in ch.prfSalts
        ? await c.env.DB.prepare(
            `SELECT p.account_id, p.public_key, p.sign_count, p.wrapped_vk, p.kind, a.kdf_m, a.kdf_t, a.kdf_p
             FROM passkey p JOIN account a ON a.id = p.account_id WHERE p.credential_id = ? AND a.email = ?
             AND (a.email_verified_at IS NOT NULL OR ?3 = 0)`,
          )
            // 監査 T-08 (#1547): an address not yet proven signs in nowhere (EMAIL_VERIFY=1)
            .bind(credId, ch.email, c.get("cfg").verifyEmail ? 1 : 0)
            .first<{ account_id: string; public_key: string; sign_count: number; wrapped_vk: string; kind: string; kdf_m: number; kdf_t: number; kdf_p: number }>()
        : null;
    // #3506: without the PIN only for a security key of an account with "PIN not required" and this device's live
    // wrap; this device's own authenticator (Windows Hello…) and every other case keep needing user verification
    const pinWrap = isWrapId(b?.pin_wrap) ? b.pin_wrap : null;
    const pinSecret = row && pinWrap && row.kind === "security_key" ? await keyPinSecret(c, row.account_id, pinWrap) : null;
    let v;
    if (row) {
      try {
        v = await verifyAuthenticationResponse({
          response: b!.credential as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
          expectedChallenge: ch.challenge,
          // #3396: the vault's own origin, or the project's extension (cfg.extensionOrigins) asking from its own
          // page. Only here: registration and the second step keep the vault's origin alone
          expectedOrigin: [rp.origin, ...cfg.extensionOrigins],
          expectedRPID: rp.rpID,
          credential: { id: credId, publicKey: fromB64url(row.public_key), counter: row.sign_count },
          requireUserVerification: pinSecret === null,
        });
      } catch {
        v = null;
      }
    }
    if (!row || !v?.verified) {
      await failAttempt(c, keys, now);
      await audit(c, row?.account_id ?? null, "login_passkey_fail");
      return c.json({ error: "invalid credentials" }, 401);
    }
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE passkey SET sign_count = ? WHERE credential_id = ?").bind(v.authenticationInfo.newCounter, credId),
      c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]),
    ]);
    if (await isDisabled(c, row.account_id)) return c.json({ error: "account disabled" }, 403);
    const verified = v.authenticationInfo.userVerified;
    await audit(c, row.account_id, verified ? "login_passkey" : "login_passkey_nopin");
    // #3506: the server's half for this device's wrap (touch without the PIN), or a new wrap right after a touch
    // with the PIN when the device asked for one ("new") and the account has the setting on
    let pin: { pin_secret?: string; pin_wrap?: { id: string; secret: string } } = {};
    if (pinSecret !== null && pinWrap) {
      await keyPinUsed(c, pinWrap, now);
      pin = { pin_secret: pinSecret };
    } else if (b?.pin_wrap === "new" && verified && row.kind === "security_key") {
      const made = await newKeyPinWrap(c, row.account_id, now);
      if (made) pin = { pin_wrap: made };
    }
    // #3352: with `include`, what the app reads next comes in the same answer (src/first.ts)
    return c.json(
      await withFirst(c, { ...(await newSession(c, row.account_id, now, sk)), account_id: row.account_id, wrapped_vk: row.wrapped_vk, kdf: kdfOf(row), ...pin }, b?.include, {
        accountId: row.account_id,
        enrollOnly: false,
        service: false,
      }),
    );
  });
}
