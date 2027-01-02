// ---------- registered devices: master password + the phone's fingerprint, no security key (#5584) ----------
// The owner's decision: with the master password a registered phone asks for the fingerprint and nothing more;
// a passkey signs in on its own. What must not happen: the app saying "the fingerprint passed" and the server
// believing it (someone with the stolen password would say the same from their own device). So:
//   - the app keeps a signing key (ECDSA P-256) in the phone's secure hardware, usable only after the
//     fingerprint or the phone's PIN; the private half never leaves the phone;
//   - a master-password sign-in still stops at the second step (routes/seckeys.ts). Its answer lists the ids
//     of the account's registered devices (second_factor.devices); a device that is one of them finishes with
//       POST /api/login/2fa { challenge_id, kind: "device", device_id, signature }
//     where the signature is over this sign-in's own challenge (random, 5 minutes, used once: the pending row
//     is deleted when the sign-in ends), so a signature seen before opens nothing;
//   - a device is registered only inside a sign-in that passed a real second step in the same request:
//       POST /api/login/2fa { ..., enroll_device: { public_key, name, signature } }
//     (not with "device" itself, not on the poll of an approval made elsewhere), and proves it holds the key;
//   - the owner sees the devices and removes one (GET /api/login-devices, POST /api/login-devices/:id/remove).
//     The recovery reset removes them with the security keys.
// A wrong, missing or replayed signature and a removed device count like any wrong second step, and the
// sign-in then still needs the key or the code. Not under REQUIRE_SECOND_FACTOR=hardware.
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { type App, audit, type C, requireSession } from "./http.ts";
import { notifyAccount } from "./notify.ts";
import { randomToken } from "./util.ts";

export const MAX_LOGIN_DEVICES = 10;
const ID_RE = /^[A-Za-z0-9_-]{43}$/;

type Pending = { id: string; account_id: string; challenge: string };

/** What the device signs. The label keeps a registration proof from being used as a sign-in, and the reverse. */
export const deviceMessage = (what: "sign-in" | "enroll", challengeId: string, challenge: string): Uint8Array =>
  utf8(`cap-security device ${what} v1\n${challengeId}\n${challenge}`);

/** r ‖ s (64 bytes) from a P-256 signature given either that way or as DER (what Android's Signature gives). Null when neither. */
export function rawSignature(sig: Uint8Array): Uint8Array | null {
  if (sig.length === 64) return sig;
  // SEQUENCE { INTEGER r, INTEGER s }, short lengths only (a P-256 signature is at most 72 bytes)
  if (sig.length < 8 || sig.length > 72 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  const out = new Uint8Array(64);
  let at = 2;
  for (const off of [0, 32]) {
    if (sig[at] !== 0x02) return null;
    const len = sig[at + 1]!;
    let from = at + 2;
    const end = from + len;
    if (len < 1 || len > 33 || end > sig.length) return null;
    if (len === 33) {
      if (sig[from] !== 0) return null;
      from++;
    }
    out.set(sig.subarray(from, end), off + 32 - (end - from));
    at = end;
  }
  return at === sig.length ? out : null;
}

function bytes(v: unknown, max: number): Uint8Array | null {
  if (typeof v !== "string" || !v || v.length > max) return null;
  try {
    return fromB64url(v);
  } catch {
    return null;
  }
}

async function verify(publicKey: string, message: Uint8Array, signature: unknown): Promise<boolean> {
  const spki = bytes(publicKey, 200);
  const sig = bytes(signature, 120);
  const raw = sig ? rawSignature(sig) : null;
  if (!spki || !raw) return false;
  try {
    const key = await crypto.subtle.importKey("spki", spki as Uint8Array<ArrayBuffer>, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>);
  } catch {
    return false;
  }
}

const allowed = (c: C) => c.get("cfg").requireSecondFactor !== "hardware";

/** The ids of the account's registered devices, as a statement (startSecondStep sends it with its own writes). */
export const deviceIdsStatement = (c: C, accountId: string): D1PreparedStatement =>
  c.env.DB.prepare("SELECT id FROM login_device WHERE account_id = ? ORDER BY created_at").bind(accountId);
/** Null where devices are not taken (REQUIRE_SECOND_FACTOR=hardware): the answer then says nothing about them. */
export const deviceIdsShown = (c: C, rows: { id: string }[] | undefined): string[] | null => (allowed(c) ? (rows ?? []).map((r) => r.id) : null);

/** A registered device's signature over the pending sign-in's challenge. The caller counts a false like any wrong answer. */
export async function verifyDevice(c: C, p: Pending, deviceId: unknown, signature: unknown): Promise<boolean> {
  const id = typeof deviceId === "string" && ID_RE.test(deviceId) ? deviceId : "";
  const row = id && allowed(c)
    ? await c.env.DB.prepare("SELECT public_key FROM login_device WHERE id = ? AND account_id = ?").bind(id, p.account_id).first<{ public_key: string }>()
    : null;
  if (!row || !(await verify(row.public_key, deviceMessage("sign-in", p.id, p.challenge), signature))) return false;
  await c.env.DB.prepare("UPDATE login_device SET last_used_at = ? WHERE id = ? AND account_id = ?").bind(Date.now(), id, p.account_id).run();
  return true;
}

/**
 * Registers the device that just passed a real second step of the pending sign-in `p`. Returns the new id, or
 * null when nothing was asked, the proof is wrong or the account has MAX_LOGIN_DEVICES (the sign-in goes on either way).
 */
export async function enrollDevice(c: C, p: Pending, want: unknown): Promise<string | null> {
  if (!want || typeof want !== "object" || !allowed(c)) return null;
  const w = want as { public_key?: unknown; name?: unknown; signature?: unknown };
  // eslint-disable-next-line no-control-regex
  const name = typeof w.name === "string" ? w.name.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 60) : "";
  if (typeof w.public_key !== "string" || !name) return null;
  if (!(await verify(w.public_key, deviceMessage("enroll", p.id, p.challenge), w.signature))) {
    await audit(c, p.account_id, "login_device_add_fail");
    return null;
  }
  const id = toB64url(randomToken());
  const res = await c.env.DB.prepare(
    "INSERT INTO login_device (id, account_id, public_key, name, created_at) SELECT ?1, ?2, ?3, ?4, ?5 WHERE (SELECT COUNT(*) FROM login_device WHERE account_id = ?2) < ?6",
  )
    .bind(id, p.account_id, w.public_key, name, Date.now(), MAX_LOGIN_DEVICES)
    .run();
  if (!res.meta.changes) return null;
  await audit(c, p.account_id, "login_device_add");
  await notifyAccount(c, p.account_id, "login_device_add");
  return id;
}

export function loginDeviceRoutes(app: Hono<App>) {
  app.get("/api/login-devices", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare("SELECT id, name, created_at, last_used_at FROM login_device WHERE account_id = ? ORDER BY created_at")
      .bind(c.get("session").accountId)
      .all<{ id: string; name: string; created_at: number; last_used_at: number | null }>();
    return c.json({ devices: results });
  });

  // No master password again: removing a device only takes a shortcut away (that device is asked for the second step again).
  app.post("/api/login-devices/:id/remove", requireSession, async (c) => {
    const s = c.get("session");
    const res = await c.env.DB.prepare("DELETE FROM login_device WHERE account_id = ? AND id = ?").bind(s.accountId, c.req.param("id")).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "login_device_remove");
    return c.json({ ok: true });
  });
}
