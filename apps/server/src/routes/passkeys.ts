// ---------- passkeys (WebAuthn PRF) ----------
// The server verifies WebAuthn signatures and stores the PRF-wrapped VK. It
// never sees the PRF output, so a passkey row alone cannot decrypt anything.

import { notifyAccount } from "../notify.ts";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY, relyingParty } from "../config.ts";
import { b64Bytes, hmacSha256, isBlob, normEmail, randomToken } from "../util.ts";
import { type App, audit, type C, ipOf, isDisabled, isLimited, json, kdfOf, loginKeys, newSession, overLimit, perIpKey, recordFailure, requireSession, unauthorized } from "../http.ts";
import { needPassword } from "./seckeys.ts";

const PRF_SALT_BYTES = 32;

async function saveChallenge(c: C, kind: "register" | "login", challenge: string, accountId: string | null, email: string | null, prfSalts: Record<string, string>) {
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
async function takeChallenge(c: C, id: unknown, kind: "register" | "login") {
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
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "passkey_add");
    if (bad) return bad;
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
      authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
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
    const res = await c.env.DB.prepare(
      `INSERT INTO passkey (credential_id, account_id, public_key, sign_count, prf_salt, wrapped_vk, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
    )
      .bind(cred.id, s.accountId, toB64url(cred.publicKey), cred.counter, ch.prfSalts[""]!, b.wrapped_vk as string, Date.now())
      .run();
    if (!res.meta.changes) return c.json({ error: "passkey already registered" }, 409);
    await audit(c, s.accountId, "passkey_add");
    await notifyAccount(c, s.accountId, "passkey_add");
    return c.json({ id: cred.id }, 201);
  });

  app.get("/api/passkeys", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT credential_id, created_at FROM passkey WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ credential_id: string; created_at: number }>();
    return c.json({ passkeys: results.map((r) => ({ id: r.credential_id, created_at: r.created_at })) });
  });

  app.delete("/api/passkeys/:id", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "passkey_remove");
    if (bad) return bad;
    const res = await c.env.DB.prepare("DELETE FROM passkey WHERE account_id = ? AND credential_id = ?").bind(s.accountId, c.req.param("id")).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "passkey_remove");
    await notifyAccount(c, s.accountId, "passkey_remove");
    return c.json({ ok: true });
  });

  app.post("/api/passkey/login/options", async (c) => {
    const cfg = c.get("cfg");
    // with company sign-in required, every sign-in goes through the identity provider (password + ticket)
    if (cfg.sso?.required) return c.json({ error: "sso required" }, 403);
    const email = normEmail((await json(c))?.email);
    if (await overLimit(c, await perIpKey(c, "pre", email ?? ""), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    if (!email) return c.json({ error: "invalid email" }, 400);
    const rp = relyingParty(cfg, c.req.url);
    const { results } = await c.env.DB.prepare(
      "SELECT p.credential_id, p.prf_salt FROM passkey p JOIN account a ON a.id = p.account_id WHERE a.email = ?",
    )
      .bind(email)
      .all<{ credential_id: string; prf_salt: string }>();
    const salts: Record<string, string> = {};
    for (const r of results) salts[r.credential_id] = r.prf_salt;
    if (!results.length) {
      // Unknown email or no passkey: a stable fake credential, so the answer has the same shape.
      const fake = await hmacSha256(cfg.pepper, utf8(`passkey|${email}`));
      salts[toB64url(fake.subarray(0, 16))] = toB64url(fake.subarray(16));
    }
    const options = await generateAuthenticationOptions({
      rpID: rp.rpID,
      allowCredentials: Object.keys(salts).map((id) => ({ id })),
      userVerification: "required",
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
    const ch = await takeChallenge(c, b?.challenge_id, "login");
    if (!ch?.email) return c.json({ error: "challenge expired" }, 400);
    const cred = b?.credential as { id?: unknown } | undefined;
    const credId = typeof cred?.id === "string" ? cred.id : "";
    const now = Date.now();
    const keys = await loginKeys(ch.email, ipOf(c));
    if (await isLimited(c.env.DB, keys, now)) return c.json({ error: "too many attempts" }, 429);

    const row =
      credId in ch.prfSalts
        ? await c.env.DB.prepare(
            `SELECT p.account_id, p.public_key, p.sign_count, p.wrapped_vk, a.kdf_m, a.kdf_t, a.kdf_p
             FROM passkey p JOIN account a ON a.id = p.account_id WHERE p.credential_id = ? AND a.email = ?`,
          )
            .bind(credId, ch.email)
            .first<{ account_id: string; public_key: string; sign_count: number; wrapped_vk: string; kdf_m: number; kdf_t: number; kdf_p: number }>()
        : null;
    let v;
    if (row) {
      try {
        v = await verifyAuthenticationResponse({
          response: b!.credential as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
          expectedChallenge: ch.challenge,
          expectedOrigin: rp.origin,
          expectedRPID: rp.rpID,
          credential: { id: credId, publicKey: fromB64url(row.public_key), counter: row.sign_count },
          requireUserVerification: true,
        });
      } catch {
        v = null;
      }
    }
    if (!row || !v?.verified) {
      await recordFailure(c.env.DB, keys, now);
      await audit(c, row?.account_id ?? null, "login_passkey_fail");
      return c.json({ error: "invalid credentials" }, 401);
    }
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE passkey SET sign_count = ? WHERE credential_id = ?").bind(v.authenticationInfo.newCounter, credId),
      c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]),
    ]);
    if (await isDisabled(c, row.account_id)) return c.json({ error: "account disabled" }, 403);
    await audit(c, row.account_id, "login_passkey");
    return c.json({ ...(await newSession(c, row.account_id, now)), account_id: row.account_id, wrapped_vk: row.wrapped_vk, kdf: kdfOf(row) });
  });
}
