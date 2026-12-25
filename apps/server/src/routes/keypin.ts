// ---------- the security key's PIN, required or not (#3506, #3261) ----------
// Default (account.key_pin_optional = 0): every passkey sign-in needs user verification (the PIN), as before.
//
// Why the PIN cannot simply be dropped: WebAuthn Level 3 builds PRF on CTAP2 hmac-secret with user
// verification, whatever userVerification asks for, so the PRF that wraps the vault key (passkey.wrapped_vk)
// always costs the PIN. "Not required" therefore adds a second way that does not use PRF at all:
//   - a device opened with a security key AND its PIN keeps the vault key wrapped twice: inner under
//     HKDF(secret) (packages/core: wrapVaultKeyForPinWrap), outer under a key of its own the page cannot read
//     out (apps/web/src/ui/dkstore.ts: IndexedDB, non-extractable AES-GCM). `secret` is kept here only.
//   - next time the device asks for a touch without the PIN (userVerification "discouraged", no PRF) and
//     names its wrap; POST /api/passkey/login accepts the assertion without UV only for a security key of an
//     account with the setting on and a live wrap, and then hands `secret` over. A device's copy without the
//     server's half, or the server's half without the device's copy, opens nothing.
//   - this device's own authenticator (Windows Hello, Touch ID, a phone) keeps needing UV in every case.
// Turning it on asks for the master password, one touch WITH the PIN (proof the key is the owner's) and one
// touch WITHOUT it: a key whose credential was made with credProtect "UV required" refuses that touch, and the
// setting then stays "required" (409 reregister: the key has to be added again). Turning it back to "required",
// removing a device, a recovery reset and removing the account drop the wraps (the device's copies go dead).

import { generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
import { type Hono } from "hono";
import { fromB64url, toB64url } from "@cap/core/encoding";
import { notifyAccount } from "../notify.ts";
import { relyingParty } from "../config.ts";
import { b64Bytes, randomToken } from "../util.ts";
import { type App, audit, type C, json, requireSession, unauthorized, uaOf } from "../http.ts";
import { needPassword } from "./seckeys.ts";
import { passkeyTransports, saveChallenge, takeChallenge } from "./passkeys.ts";

/** Devices that may open without the PIN at once; the one used longest ago makes room for a new one. */
export const KEY_PIN_MAX_DEVICES = 10;
const WRAP_ID = /^[A-Za-z0-9_-]{43}$/;

export const KEY_PIN_REREGISTER =
  "this security key asks for its PIN on every touch (it was added with the PIN made compulsory): add it again to open without the PIN";

export const isWrapId = (v: unknown): v is string => typeof v === "string" && WRAP_ID.test(v);

/** The server's half of a device's wrap, when the account has the setting on and the wrap is still there. */
export async function keyPinSecret(c: C, accountId: string, wrapId: string): Promise<string | null> {
  const r = await c.env.DB.prepare(
    "SELECT w.secret FROM key_pin_wrap w JOIN account a ON a.id = w.account_id WHERE w.id = ? AND w.account_id = ? AND a.key_pin_optional = 1",
  )
    .bind(wrapId, accountId)
    .first<{ secret: string }>();
  return r?.secret ?? null;
}

export async function keyPinUsed(c: C, wrapId: string, now: number) {
  await c.env.DB.prepare("UPDATE key_pin_wrap SET last_used_at = ? WHERE id = ?").bind(now, wrapId).run();
}

/**
 * A new wrap for the device asking (made only right after a touch WITH the PIN). null when the account has the
 * setting off: the insert itself checks it, so a setting turned off meanwhile cannot be raced.
 */
export async function newKeyPinWrap(c: C, accountId: string, now: number): Promise<{ id: string; secret: string } | null> {
  const id = toB64url(randomToken());
  const secret = toB64url(randomToken());
  const [, ins] = await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM key_pin_wrap WHERE id IN (SELECT id FROM key_pin_wrap WHERE account_id = ?1
         ORDER BY COALESCE(last_used_at, created_at) DESC LIMIT -1 OFFSET ?2)`,
    ).bind(accountId, KEY_PIN_MAX_DEVICES - 1),
    c.env.DB.prepare(
      `INSERT INTO key_pin_wrap (id, account_id, secret, label, created_at)
       SELECT ?1, ?2, ?3, ?4, ?5 FROM account WHERE id = ?2 AND key_pin_optional = 1`,
    ).bind(id, accountId, secret, uaOf(c).slice(0, 120), now),
  ]);
  return ins?.meta.changes ? { id, secret } : null;
}

type Touch = { challenge_id?: unknown; credential?: unknown };

/** One touch of one of the account's security keys against a keypin challenge; uv: whether the PIN must be in it. */
async function verifyTouch(c: C, accountId: string, t: Touch | undefined, uv: boolean): Promise<{ ok: boolean; credId: string }> {
  const ch = await takeChallenge(c, t?.challenge_id, "keypin");
  const credId = typeof (t?.credential as { id?: unknown } | undefined)?.id === "string" ? ((t!.credential as { id: string }).id) : "";
  if (!ch || ch.account_id !== accountId || !credId) return { ok: false, credId };
  const row = await c.env.DB.prepare("SELECT public_key, sign_count FROM passkey WHERE credential_id = ? AND account_id = ? AND kind = 'security_key'")
    .bind(credId, accountId)
    .first<{ public_key: string; sign_count: number }>();
  if (!row) return { ok: false, credId };
  const rp = relyingParty(c.get("cfg"), c.req.url);
  try {
    const v = await verifyAuthenticationResponse({
      response: t!.credential as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
      expectedChallenge: ch.challenge,
      expectedOrigin: rp.origin,
      expectedRPID: rp.rpID,
      credential: { id: credId, publicKey: fromB64url(row.public_key), counter: row.sign_count },
      requireUserVerification: uv,
    });
    if (!v.verified) return { ok: false, credId };
    await c.env.DB.prepare("UPDATE passkey SET sign_count = ? WHERE credential_id = ?").bind(v.authenticationInfo.newCounter, credId).run();
    return { ok: true, credId };
  } catch {
    return { ok: false, credId };
  }
}

export function keyPinRoutes(app: Hono<App>) {
  app.get("/api/account/key-pin", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const a = await c.env.DB.prepare("SELECT key_pin_optional FROM account WHERE id = ?").bind(id).first<{ key_pin_optional: number }>();
    if (!a) return unauthorized(c);
    const { results } = await c.env.DB.prepare("SELECT id, label, created_at, last_used_at FROM key_pin_wrap WHERE account_id = ? ORDER BY created_at")
      .bind(id)
      .all<{ id: string; label: string; created_at: number; last_used_at: number | null }>();
    return c.json({ optional: a.key_pin_optional === 1, devices: a.key_pin_optional === 1 ? results : [] });
  });

  // Two challenges for the switch: one touch with the PIN, one without (the try)
  app.post("/api/account/key-pin/options", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "key_pin_off");
    if (bad) return bad;
    const { results } = await c.env.DB.prepare("SELECT credential_id, transports FROM passkey WHERE account_id = ? AND kind = 'security_key'")
      .bind(s.accountId)
      .all<{ credential_id: string; transports: string }>();
    if (!results.length) return c.json({ error: "add a security key first", security_keys: 0 }, 409);
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const allow = results.map((r) => ({ id: r.credential_id, transports: (r.transports ? passkeyTransports(JSON.parse(r.transports)) : []) as never[] }));
    const one = async (userVerification: "required" | "discouraged") => {
      const options = await generateAuthenticationOptions({ rpID: rp.rpID, allowCredentials: allow, userVerification });
      return { challenge_id: await saveChallenge(c, "keypin", options.challenge, s.accountId, null, {}), options };
    };
    return c.json({ pin: await one("required"), trial: await one("discouraged") });
  });

  app.post("/api/account/key-pin", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (typeof b?.optional !== "boolean") return c.json({ error: "invalid request" }, 400);
    const bad = await needPassword(c, s.accountId, b64Bytes(b.ak, 32), b.optional ? "key_pin_off" : "key_pin_on");
    if (bad) return bad;
    const now = Date.now();
    if (!b.optional) {
      // back to "required": every device's wrap goes, so their copies open nothing any more
      await c.env.DB.batch([
        c.env.DB.prepare("UPDATE account SET key_pin_optional = 0 WHERE id = ?").bind(s.accountId),
        c.env.DB.prepare("DELETE FROM key_pin_wrap WHERE account_id = ?").bind(s.accountId),
      ]);
      await audit(c, s.accountId, "key_pin_on");
      await notifyAccount(c, s.accountId, "key_pin_on");
      return c.json({ optional: false });
    }
    const pin = await verifyTouch(c, s.accountId, b.pin as Touch | undefined, true);
    if (!pin.ok) {
      await audit(c, s.accountId, "key_pin_off_fail");
      return c.json({ error: "touch a security key of this account and enter its PIN" }, 400);
    }
    const trial = await verifyTouch(c, s.accountId, b.trial as Touch | undefined, false);
    if (!trial.ok) {
      // the setting stays "required": the person is told to add the key again (KEY_PIN_REREGISTER)
      await audit(c, s.accountId, "key_pin_off_refused");
      return c.json({ error: KEY_PIN_REREGISTER, reregister: true }, 409);
    }
    await c.env.DB.prepare("UPDATE account SET key_pin_optional = 1 WHERE id = ?").bind(s.accountId).run();
    // this device was just opened (password) and touched with the PIN: its wrap is made now
    const wrap = await newKeyPinWrap(c, s.accountId, now);
    await audit(c, s.accountId, "key_pin_off");
    await notifyAccount(c, s.accountId, "key_pin_off");
    return c.json({ optional: true, wrap });
  });

  app.delete("/api/account/key-pin/devices/:id", requireSession, async (c) => {
    const s = c.get("session");
    const bad = await needPassword(c, s.accountId, b64Bytes((await json(c))?.ak, 32), "key_pin_device_remove");
    if (bad) return bad;
    const res = await c.env.DB.prepare("DELETE FROM key_pin_wrap WHERE id = ? AND account_id = ?").bind(c.req.param("id"), s.accountId).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "key_pin_device_remove");
    return c.json({ ok: true });
  });
}
