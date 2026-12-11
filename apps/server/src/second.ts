// ---------- an authenticator app (TOTP) and backup codes: more second steps ----------
// Next to security keys (routes/seckeys.ts), a master-password sign-in can also ask for
// - a 6-digit code from an authenticator app (RFC 6238: SHA-1, 30 s, 6 digits, ±1 step), or
// - one of 10 backup codes (shown once when the app is set up, kept only as SHA-256, used once).
// Neither takes part in encryption: the vault keys never depend on them (zero knowledge is unchanged).
// The TOTP secret is sealed (AES-GCM) with a key derived from PEPPER, so a copy of the database alone
// does not give the codes. Setting up, removing and new backup codes need the master password (AK)
// again, so a stolen session alone cannot switch the second step off.
//
// The TOTP and backup-code functions are the ones of the operator's shared auth kit (totp.ts,
// used by the operator's other sites), copied here because this open-source server must build on its
// own. apps/server/test/cloud/second-kit.test.ts checks they still give the same answers.

import { notifyAccount } from "./notify.ts";
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { b64Bytes, hmacSha256, sha256 } from "./util.ts";
import { type App, audit, type C, json, requireSession, unauthorized } from "./http.ts";
import { needPassword } from "./routes/seckeys.ts";

// ----- TOTP (auth-kit totp.ts) -----
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function b32enc(b: Uint8Array): string {
  let bits = 0, val = 0, out = "";
  for (const x of b) {
    val = (val << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
export function b32dec(s: string): Uint8Array {
  const out: number[] = [];
  let bits = 0, val = 0;
  for (const ch of s.replace(/=+$/, "").toUpperCase()) {
    const i = B32.indexOf(ch);
    if (i < 0) continue;
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}
export async function hotp(secret: string, counter: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", b32dec(secret) as Uint8Array<ArrayBuffer>, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setUint32(4, counter >>> 0);
  new DataView(msg.buffer).setUint32(0, Math.floor(counter / 2 ** 32));
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19]! & 15;
  const n = ((h[o]! & 127) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(n % 1e6).padStart(6, "0");
}
/** The 30-second step the code belongs to (now, or one step either side), or null. Steps up to `last` are refused (no reuse). */
export async function totpStep(secret: string, code: string, last: number | null, atSec = Math.floor(Date.now() / 1000)): Promise<number | null> {
  const t = Math.floor(atSec / 30);
  for (const d of [0, -1, 1]) {
    const st = t + d;
    if (last && st <= last) continue;
    if ((await hotp(secret, st)) === code) return st;
  }
  return null;
}
export const newSecret = () => b32enc(crypto.getRandomValues(new Uint8Array(20)));
export const otpauthUrl = (issuer: string, account: string, secret: string) =>
  `otpauth://totp/${encodeURIComponent(`${issuer}:${account}`)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

// ----- backup codes (auth-kit recoveryCodes / hashCodes) -----
export const normCode = (v: string) => v.toLowerCase().replace(/[^a-z0-9]/g, "");
/** 10 codes of 10 letters (shown as 5-5), without look-alikes (0 o 1 l i). */
export function backupCodes(): string[] {
  const abc = "abcdefghjkmnpqrstuvwxyz23456789";
  const pick = () => {
    for (;;) {
      const x = crypto.getRandomValues(new Uint8Array(1))[0]!;
      if (x < 248) return abc[x % abc.length]!; // 248 = 8 × 31: keeps every letter equally likely
    }
  };
  return Array.from({ length: 10 }, () => {
    const w = Array.from({ length: 10 }, pick).join("");
    return `${w.slice(0, 5)}-${w.slice(5)}`;
  });
}
const codeHash = async (v: string) => toB64url(await sha256(utf8("rc:" + normCode(v))));
export const hashCodes = async (codes: string[]) => JSON.stringify(await Promise.all(codes.map(codeHash)));

// ----- sealing the TOTP secret -----
async function sealKey(pepper: Uint8Array): Promise<CryptoKey> {
  const raw = await hmacSha256(pepper, utf8("cap-security totp seal v1"));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
export async function seal(pepper: Uint8Array, secret: string, accountId: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(accountId) }, await sealKey(pepper), utf8(secret)));
  return `${toB64url(iv)}.${toB64url(ct)}`;
}
export async function unseal(pepper: Uint8Array, v: string, accountId: string): Promise<string> {
  const [iv, ct] = v.split(".");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64url(iv!), additionalData: utf8(accountId) }, await sealKey(pepper), fromB64url(ct!));
  return new TextDecoder().decode(pt);
}

// ----- what the sign-in uses -----
type Row = { email: string; totp_enc: string | null; totp_at: number | null; totp_step: number | null; totp_pending: string | null; totp_pending_at: number | null; backup_codes: string | null };
const rowOf = (c: C, accountId: string) =>
  c.env.DB.prepare("SELECT email, totp_enc, totp_at, totp_step, totp_pending, totp_pending_at, backup_codes FROM account WHERE id = ?").bind(accountId).first<Row>();
const codesOf = (r: Row | null): string[] => {
  try {
    const v = JSON.parse(r?.backup_codes || "[]");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
};

/** Which of the code-based second steps the account has: an authenticator app, unused backup codes. */
export async function codeKinds(c: C, accountId: string): Promise<{ totp: boolean; backup: number }> {
  const r = await rowOf(c, accountId);
  return { totp: !!r?.totp_enc, backup: codesOf(r).length };
}

/** A 6-digit code from the app. Accepted once: the step is moved on only if no one else did first. */
export async function checkTotp(c: C, accountId: string, input: unknown): Promise<boolean> {
  const code = typeof input === "string" ? input.replace(/\s/g, "") : "";
  if (!/^\d{6}$/.test(code)) return false;
  const r = await rowOf(c, accountId);
  if (!r?.totp_enc) return false;
  const st = await totpStep(await unseal(c.get("cfg").pepper, r.totp_enc, accountId), code, r.totp_step);
  if (st === null) return false;
  const res = await c.env.DB.prepare("UPDATE account SET totp_step = ? WHERE id = ? AND COALESCE(totp_step, 0) < ?").bind(st, accountId, st).run();
  return !!res.meta.changes;
}

/** A backup code. Removed when used; two requests with the same code: only one passes. */
export async function useBackup(c: C, accountId: string, input: unknown): Promise<boolean> {
  const n = typeof input === "string" ? normCode(input) : "";
  if (n.length !== 10) return false;
  const r = await rowOf(c, accountId);
  const list = codesOf(r);
  const h = await codeHash(n);
  if (!list.includes(h)) return false;
  const res = await c.env.DB.prepare("UPDATE account SET backup_codes = ? WHERE id = ? AND backup_codes = ?")
    .bind(JSON.stringify(list.filter((x) => x !== h)), accountId, r!.backup_codes)
    .run();
  return !!res.meta.changes;
}

/** The SQL that switches the code-based steps off (the recovery-code reset, the last factor removed). */
export const clearCodes = (c: C, accountId: string, alsoBackup = true) =>
  c.env.DB.prepare(
    `UPDATE account SET totp_enc = NULL, totp_at = NULL, totp_step = NULL, totp_pending = NULL, totp_pending_at = NULL${alsoBackup ? ", backup_codes = NULL" : ""} WHERE id = ?`,
  ).bind(accountId);

/** After a security key or the app is removed: with no second step left, the backup codes go too. */
export async function dropBackupIfAlone(c: C, accountId: string) {
  await c.env.DB.prepare(
    "UPDATE account SET backup_codes = NULL WHERE id = ?1 AND totp_enc IS NULL AND NOT EXISTS (SELECT 1 FROM security_key WHERE account_id = ?1)",
  ).bind(accountId).run();
}

const SETUP_MS = 10 * 60 * 1000;

export function secondFactorRoutes(app: Hono<App>) {
  // The Security screen: every second step at a glance.
  app.get("/api/second-factor", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const r = await rowOf(c, id);
    if (!r) return unauthorized(c);
    const k = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM security_key WHERE account_id = ?").bind(id).first<{ n: number }>();
    return c.json({ security_keys: k?.n ?? 0, totp: !!r.totp_enc, totp_at: r.totp_at, backup_codes: codesOf(r).length });
  });

  // 1. a new secret for the app (master password again). Not in use until a code from the app confirms it.
  app.post("/api/totp/setup", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const bad = await needPassword(c, id, b64Bytes((await json(c))?.ak, 32), "totp_setup");
    if (bad) return bad;
    const r = await rowOf(c, id);
    if (!r) return unauthorized(c);
    if (r.totp_enc) return c.json({ error: "authenticator app already on" }, 409);
    const secret = newSecret();
    await c.env.DB.prepare("UPDATE account SET totp_pending = ?, totp_pending_at = ? WHERE id = ?")
      .bind(await seal(c.get("cfg").pepper, secret, id), Date.now(), id)
      .run();
    return c.json({ secret, otpauth: otpauthUrl(c.get("cfg").appName, r.email, secret) });
  });

  // 2. the first code from the app turns it on and gives the backup codes (shown once).
  app.post("/api/totp/enable", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const code = String((await json(c))?.code ?? "").replace(/\s/g, "");
    const r = await rowOf(c, id);
    if (!r) return unauthorized(c);
    if (r.totp_enc) return c.json({ error: "authenticator app already on" }, 409);
    if (!r.totp_pending || !r.totp_pending_at || r.totp_pending_at + SETUP_MS < Date.now()) return c.json({ error: "setup expired" }, 400);
    const secret = await unseal(c.get("cfg").pepper, r.totp_pending, id);
    const st = /^\d{6}$/.test(code) ? await totpStep(secret, code, null) : null;
    if (st === null) {
      await audit(c, id, "totp_enable_fail");
      return c.json({ error: "wrong code" }, 400);
    }
    const codes = backupCodes();
    const res = await c.env.DB.prepare(
      "UPDATE account SET totp_enc = totp_pending, totp_at = ?, totp_step = ?, totp_pending = NULL, totp_pending_at = NULL, backup_codes = ? WHERE id = ? AND totp_pending = ? AND totp_enc IS NULL",
    )
      .bind(Date.now(), st, await hashCodes(codes), id, r.totp_pending)
      .run();
    if (!res.meta.changes) return c.json({ error: "setup expired" }, 400);
    await audit(c, id, "totp_enable");
    await notifyAccount(c, id, "totp_enable");
    return c.json({ backup_codes: codes });
  });

  app.post("/api/totp/remove", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const bad = await needPassword(c, id, b64Bytes((await json(c))?.ak, 32), "totp_remove");
    if (bad) return bad;
    const res = await clearCodes(c, id, false).run();
    if (!res.meta.changes) return unauthorized(c);
    await dropBackupIfAlone(c, id);
    await audit(c, id, "totp_remove");
    await notifyAccount(c, id, "totp_remove");
    return c.json({ ok: true });
  });

  // New backup codes (the old ones stop working). Only while some second step is on.
  app.post("/api/backup-codes", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const bad = await needPassword(c, id, b64Bytes((await json(c))?.ak, 32), "backup_codes");
    if (bad) return bad;
    const codes = backupCodes();
    const res = await c.env.DB.prepare(
      "UPDATE account SET backup_codes = ?1 WHERE id = ?2 AND (totp_enc IS NOT NULL OR EXISTS (SELECT 1 FROM security_key WHERE account_id = ?2))",
    )
      .bind(await hashCodes(codes), id)
      .run();
    if (!res.meta.changes) return c.json({ error: "no second step" }, 400);
    await audit(c, id, "backup_codes_new");
    await notifyAccount(c, id, "backup_codes_new");
    return c.json({ backup_codes: codes });
  });
}
