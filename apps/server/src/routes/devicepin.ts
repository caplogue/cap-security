// ---------- #5169: an app that stays open on its device, and its 4-digit passcode ----------
// Four digits are 10,000 guesses, so nothing on the device may be enough to try them: the device seals the vault key
// under a key made from `secret`, which is kept here only and handed over for the right passcode. The tries are
// counted here, before the check, in one statement: after POLICY.pinMaxTries wrong ones in a row the row is deleted
// and the device's copy opens nothing any more (the master password does). The passcode itself is never sent: the
// device sends HKDF(passcode, its own random salt), and the row keeps the SHA-256 of that.
// Every route here needs a session bound to the device's key (監査 T-59), so a copied token cannot use up the tries.
// #5221: the right passcode replaces the row's id and secret in the same statement that hands the old secret over
// (`next`). The device seals under the new half from then on, so a copy of its storage taken before opens nothing
// with the right digits, and its guesses hit an id that is gone: the tries no longer come back for it each time
// the owner opens. A device that never stores `next` (it stopped in between) falls back to the master password.
// The device asks for it (`next: true`): an app from before #5221 goes on with the row it has.

import { type Hono } from "hono";
import { toB64url, utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { type App, audit, type C, json, requireSession } from "../http.ts";
import { b64Bytes, constantTimeEqual, randomToken, sha256Hex } from "../util.ts";

/** Devices with a passcode at once; the one used longest ago makes room for a new one. */
export const DEVICE_PIN_MAX = 20;
const PIN_ID = /^[A-Za-z0-9_-]{43}$/;

const unbound = (c: C) => (c.get("session").bound ? null : c.json({ error: "session not bound" }, 403));

/** The device's verifier (32 bytes, base64url) as the row keeps it, or null. */
async function verifierOf(v: unknown): Promise<string | null> {
  const b = b64Bytes(v, 32);
  return b ? sha256Hex(utf8(toB64url(b))) : null;
}

export function devicePinRoutes(app: Hono<App>) {
  // This session lives on while its device stays in use (keep), or goes back to the usual lifetime
  app.post("/api/session/keep", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (typeof b?.keep !== "boolean" || (b.old !== undefined && (typeof b.old !== "string" || b.old.length > 512))) return c.json({ error: "invalid request" }, 400);
    const no = unbound(c);
    if (no) return no;
    await c.env.DB.prepare("UPDATE session SET keep = ? WHERE token_hash = ? AND bound = 1").bind(b.keep ? 1 : 0, s.tokenHash).run();
    // #5221: `old` is the token of the session this device kept before it signed in again. It is over now, instead
    // of living on unused for POLICY.keepIdleMs. Only a kept session of the same account, and never this one.
    if (b.keep && typeof b.old === "string" && b.old) {
      const ended = await c.env.DB.prepare("DELETE FROM session WHERE token_hash = ? AND account_id = ? AND keep = 1 AND token_hash <> ?")
        .bind(await sha256Hex(utf8(b.old)), s.accountId, s.tokenHash)
        .run();
      if (ended.meta.changes) await audit(c, s.accountId, "session_keep_replaced");
    }
    await audit(c, s.accountId, b.keep ? "session_keep_on" : "session_keep_off");
    return c.json({ keep: b.keep, idle_timeout_ms: b.keep ? POLICY.keepIdleMs : POLICY.sessionIdleMs });
  });

  app.post("/api/device-pin", requireSession, async (c) => {
    const s = c.get("session");
    const no = unbound(c);
    if (no) return no;
    const verifier = await verifierOf((await json(c))?.verifier);
    if (!verifier) return c.json({ error: "invalid request" }, 400);
    const id = toB64url(randomToken());
    const secret = toB64url(randomToken());
    await c.env.DB.batch([
      c.env.DB.prepare(
        `DELETE FROM device_pin WHERE id IN (SELECT id FROM device_pin WHERE account_id = ?1
           ORDER BY COALESCE(last_used_at, created_at) DESC LIMIT -1 OFFSET ?2)`,
      ).bind(s.accountId, DEVICE_PIN_MAX - 1),
      c.env.DB.prepare("INSERT INTO device_pin (id, account_id, verifier, secret, created_at) VALUES (?, ?, ?, ?, ?)").bind(id, s.accountId, verifier, secret, Date.now()),
    ]);
    await audit(c, s.accountId, "device_pin_set");
    return c.json({ id, secret });
  });

  app.post("/api/device-pin/open", requireSession, async (c) => {
    const s = c.get("session");
    const no = unbound(c);
    if (no) return no;
    const b = await json(c);
    const verifier = await verifierOf(b?.verifier);
    if (!verifier || typeof b?.id !== "string" || !PIN_ID.test(b.id)) return c.json({ error: "invalid request" }, 400);
    // counted first, in one statement: parallel tries cannot all read "under the limit" (ASVS V15.4.2)
    const row = await c.env.DB.prepare("UPDATE device_pin SET tries = tries + 1 WHERE id = ? AND account_id = ? AND tries < ? RETURNING verifier, secret, tries")
      .bind(b.id, s.accountId, POLICY.pinMaxTries)
      .first<{ verifier: string; secret: string; tries: number }>();
    if (!row) return c.json({ error: "passcode off", left: 0 }, 410);
    if (!constantTimeEqual(verifier, row.verifier)) {
      const left = POLICY.pinMaxTries - row.tries;
      if (left <= 0) await c.env.DB.prepare("DELETE FROM device_pin WHERE id = ?").bind(b.id).run();
      await audit(c, s.accountId, left <= 0 ? "device_pin_locked" : "device_pin_fail");
      return c.json({ error: left <= 0 ? "passcode off" : "wrong passcode", left: Math.max(left, 0) }, left <= 0 ? 410 : 403);
    }
    // a device from before #5221 does not ask for `next` and could not store it: its row stays as it is
    if (b.next !== true) {
      await c.env.DB.prepare("UPDATE device_pin SET tries = 0, last_used_at = ? WHERE id = ?").bind(Date.now(), b.id).run();
      return c.json({ secret: row.secret });
    }
    // #5221: a new id and a new half, only if the half just read is still the row's (two right answers at the same
    // moment: one of them gets `next`, the other the old secret alone and its device keeps the passcode it has...
    // which is gone, so it asks for the master password next time)
    const next = { id: toB64url(randomToken()), secret: toB64url(randomToken()) };
    const moved = await c.env.DB.prepare("UPDATE device_pin SET id = ?, secret = ?, tries = 0, last_used_at = ? WHERE id = ? AND account_id = ? AND secret = ?")
      .bind(next.id, next.secret, Date.now(), b.id, s.accountId, row.secret)
      .run();
    return c.json(moved.meta.changes ? { secret: row.secret, next } : { secret: row.secret });
  });

  app.delete("/api/device-pin/:id", requireSession, async (c) => {
    const s = c.get("session");
    const res = await c.env.DB.prepare("DELETE FROM device_pin WHERE id = ? AND account_id = ?").bind(c.req.param("id"), s.accountId).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "device_pin_off");
    return c.json({ ok: true });
  });
}
