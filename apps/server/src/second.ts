// ---------- an authenticator app (TOTP) and backup codes: more second steps ----------
// Next to security keys (routes/seckeys.ts), a master-password sign-in can also ask for
// - a 6-digit code from an authenticator app (RFC 6238: SHA-1, 30 s, 6 digits, ±1 step), or
// - one of 10 backup codes (shown once when the app is set up, kept only as an HMAC keyed with the pepper, used once; 監査 T-25).
// Neither takes part in encryption: the vault keys never depend on them (zero knowledge is unchanged).
// The TOTP secret is sealed (AES-GCM) with TOTP_SEAL_KEY, or without it a key derived from PEPPER, so a
// copy of the database alone does not give the codes (監査 T-15: the seal names its key, see sealing below). Setting up, removing and new backup codes need the master password (AK)
// again, so a stolen session alone cannot switch the second step off.
//
// The TOTP and backup-code functions are the ones of the operator's shared auth kit (totp.ts,
// used by the operator's other sites), copied here because this open-source server must build on its
// own. apps/server/test/cloud/second-kit.test.ts checks they still give the same answers.

import { notifyAccount } from "./notify.ts";
import { type Hono } from "hono";
import { fromB64url, toB64url, trimTrailing, utf8 } from "@cap/core/encoding";
import { b64Bytes, constantTimeEqual, hmacSha256, sha256 } from "./util.ts";
import { type App, audit, type C, json, requireAdmin, requireSession, unauthorized } from "./http.ts";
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
  for (const ch of trimTrailing(s, "=").toUpperCase()) {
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
/**
 * The 30-second step the code belongs to (now, or the one before), or null. Steps up to `last` are refused (no reuse).
 * ASVS V6.5.5 (#1473): a future step is never taken, so a code is good for at most its own 30 seconds plus the
 * next 30 (typing it in as the window turns); docs/THREAT_MODEL.md "Authenticator app codes". The shared auth-kit
 * (the shared TOTP code of the operator's other sites) still takes one step either side.
 */
export async function totpStep(secret: string, code: string, last: number | null, atSec = Math.floor(Date.now() / 1000)): Promise<number | null> {
  const t = Math.floor(atSec / 30);
  for (const d of [0, -1]) {
    const st = t + d;
    if (last && st <= last) continue;
    if (constantTimeEqual(await hotp(secret, st), code)) return st; // ISMS 07: no early-exit string compare on the code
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
/** The auth kit's stored form (SHA-256, no key): what codes made before 監査 T-25 look like. Still accepted, never written. */
export const legacyCodeHash = async (v: string) => toB64url(await sha256(utf8("rc:" + normCode(v))));
/** Only the auth kit's form: kept so test/cloud/second-kit.unit.test.ts can compare it with the shared kit. */
export const legacyHashCodes = async (codes: string[]) => JSON.stringify(await Promise.all(codes.map(legacyCodeHash)));
// 監査 T-25: a copy of the database alone must not let anyone try the 31^10 codes offline, so the stored
// form is keyed with the pepper: "h2:<pepper version>:" + b64url(HMAC-SHA256(HMAC(pepper, "cap-security backup codes v1"), "rc:" + code)).
// The version names the pepper (T-15), so codes made before PEPPER_NEXT keep working until that pepper is removed.
type CodeKeys = Pick<SealKeys, "peppers" | "pepperVer">;
async function codeKey(k: CodeKeys, ver: number): Promise<Uint8Array | null> {
  const pepper = k.peppers.get(ver);
  return pepper ? hmacSha256(pepper, utf8("cap-security backup codes v1")) : null;
}
export async function codeHash(k: CodeKeys, v: string, ver = k.pepperVer): Promise<string> {
  const key = await codeKey(k, ver);
  if (!key) throw new Error(`no pepper version ${ver}`);
  return `h2:${ver}:${toB64url(await hmacSha256(key, utf8("rc:" + normCode(v))))}`;
}
export const hashCodes = async (k: CodeKeys, codes: string[]) => JSON.stringify(await Promise.all(codes.map((x) => codeHash(k, x))));
/** The stored value in list equal to h, compared in constant time (each entry is checked; no early exit inside a compare). */
function findCt(list: string[], h: string): string | null {
  let hit: string | null = null;
  for (const x of list) if (constantTimeEqual(x, h)) hit = x;
  return hit;
}
/** The stored value in list that this code matches (new keyed form of any pepper version the server has, or the old SHA-256 form). */
async function matchCode(k: CodeKeys, list: string[], n: string): Promise<string | null> {
  const vers = new Set<number>();
  for (const x of list) {
    const m = /^h2:(\d+):/.exec(x);
    if (m) vers.add(Number(m[1]));
  }
  for (const ver of vers) {
    if (!k.peppers.has(ver)) continue; // made with a pepper this server no longer has: those codes stop working
    const h = await codeHash(k, n, ver);
    if (findCt(list, h)) return h;
  }
  if (list.some((x) => !x.startsWith("h2:"))) {
    const old = await legacyCodeHash(n);
    if (findCt(list, old)) return old;
  }
  return null;
}

// ----- sealing the TOTP secret -----
// A seal starts with the key it was made with:
//   "v2.<iv>.<ct>"     TOTP_SEAL_KEY (HMAC(TOTP_SEAL_KEY, "cap-security totp seal v2"))
//   "v1-<n>.<iv>.<ct>" the pepper of version n (HMAC(pepper, "cap-security totp seal v1")): a server without TOTP_SEAL_KEY
//   "<iv>.<ct>"        made before the head existed = "v1-1" (PEPPER, version 1)
// Any seal whose key the server still has opens; checkTotp moves a used one to the key new seals get.
export interface SealKeys {
  peppers: ReadonlyMap<number, Uint8Array>;
  pepperVer: number;
  totpSealKey: Uint8Array | null;
}
async function aesKey(key: Uint8Array, label: string): Promise<CryptoKey> {
  const raw = await hmacSha256(key, utf8(label));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
/** The head new seals get: TOTP_SEAL_KEY when set, else the newest pepper. */
export const sealHead = (k: SealKeys) => (k.totpSealKey ? "v2" : `v1-${k.pepperVer}`);
async function keyOf(k: SealKeys, head: string): Promise<CryptoKey> {
  if (head === "v2") {
    if (!k.totpSealKey) throw new Error("seal v2 needs TOTP_SEAL_KEY");
    return aesKey(k.totpSealKey, "cap-security totp seal v2");
  }
  const m = /^v1-(\d+)$/.exec(head);
  const pepper = m ? k.peppers.get(Number(m[1])) : undefined;
  if (!pepper) throw new Error(`no key for seal ${head}`);
  return aesKey(pepper, "cap-security totp seal v1");
}
export async function seal(k: SealKeys, secret: string, accountId: string): Promise<string> {
  const head = sealHead(k);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(accountId) }, await keyOf(k, head), utf8(secret)));
  return `${head}.${toB64url(iv)}.${toB64url(ct)}`;
}
/** Opens a seal of any head. Throws when the server no longer has its key (or the seal was tampered with). */
export async function unseal(k: SealKeys, v: string, accountId: string): Promise<string> {
  const parts = v.split(".");
  const [head, iv, ct] = parts.length === 2 ? ["v1-1", parts[0], parts[1]] : parts;
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64url(iv!), additionalData: utf8(accountId) }, await keyOf(k, head!), fromB64url(ct!));
  return new TextDecoder().decode(pt);
}
const headOf = (v: string) => (v.split(".").length === 2 ? "v1-1" : v.split(".")[0]!);

// ----- what the sign-in uses -----
type Row = { email: string; totp_enc: string | null; totp_at: number | null; totp_step: number | null; totp_pending: string | null; totp_pending_at: number | null; backup_codes: string | null };
/** The account's code settings, as a statement (rowOf runs it; #3351: src/signin.ts sends it with the sign-in's other reads). */
export const codeRowStatement = (c: C, accountId: string): D1PreparedStatement =>
  c.env.DB.prepare("SELECT email, totp_enc, totp_at, totp_step, totp_pending, totp_pending_at, backup_codes FROM account WHERE id = ?").bind(accountId);
const rowOf = (c: C, accountId: string) => codeRowStatement(c, accountId).first<Row>();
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
  return codeKindsOfRow(await rowOf(c, accountId));
}
/** codeKinds from a row already read with codeRowStatement. */
export const codeKindsOfRow = (r: unknown): { totp: boolean; backup: number } => ({ totp: !!(r as Row | null)?.totp_enc, backup: codesOf((r as Row | null) ?? null).length });

/** A 6-digit code from the app. Accepted once: the step is moved on only if no one else did first. */
export async function checkTotp(c: C, accountId: string, input: unknown): Promise<boolean> {
  const code = typeof input === "string" ? input.replace(/\s/g, "") : "";
  if (!/^\d{6}$/.test(code)) return false;
  const r = await rowOf(c, accountId);
  if (!r?.totp_enc) return false;
  const cfg = c.get("cfg");
  let secret: string;
  try {
    secret = await unseal(cfg, r.totp_enc, accountId);
  } catch {
    // sealed with a key this server no longer has (PEPPER removed before the seal moved): the app cannot be
    // checked; a backup code, a security key or the recovery code still signs in
    return false;
  }
  const st = await totpStep(secret, code, r.totp_step);
  if (st === null) return false;
  // a right code: move an older seal to the key new seals get (TOTP_SEAL_KEY, or the newest pepper)
  const moved = headOf(r.totp_enc) === sealHead(cfg) ? null : await seal(cfg, secret, accountId);
  const res = await c.env.DB.prepare(
    `UPDATE account SET totp_step = ?${moved ? ", totp_enc = ?" : ""} WHERE id = ? AND COALESCE(totp_step, 0) < ?${moved ? " AND totp_enc = ?" : ""}`,
  ).bind(...(moved ? [st, moved, accountId, st, r.totp_enc] : [st, accountId, st])).run();
  return !!res.meta.changes;
}

/** A backup code. Removed when used; two requests with the same code: only one passes. */
export async function useBackup(c: C, accountId: string, input: unknown): Promise<boolean> {
  const n = typeof input === "string" ? normCode(input) : "";
  if (n.length !== 10) return false;
  const r = await rowOf(c, accountId);
  const list = codesOf(r);
  const h = await matchCode(c.get("cfg"), list, n);
  if (h === null) return false; // an old-form code that matched is removed like any other: there is no plain code to rewrite it with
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

/**
 * Each person (not a service account) with the time of their oldest second step or passkey that is still in place.
 * A step that was removed is not counted for any month: the months show who has one now, by when they set it up.
 */
const MFA_SQL = `SELECT a.created_at,
  MIN(COALESCE(a.totp_at, 9e15), COALESCE((SELECT MIN(created_at) FROM security_key WHERE account_id = a.id), 9e15),
      COALESCE((SELECT MIN(created_at) FROM passkey WHERE account_id = a.id), 9e15)) AS first_at,
  a.totp_enc IS NOT NULL AS totp,
  (SELECT COUNT(*) FROM security_key WHERE account_id = a.id) > 0 AS keys,
  (SELECT COUNT(*) FROM passkey WHERE account_id = a.id) > 0 AS passkeys
  FROM account a WHERE a.service_owner IS NULL AND a.public_key IS NOT NULL`;
const JST = 9 * 3600 * 1000;
const MONTHS = 12;

/** The last MONTHS months in Japan time (oldest first), each counted at its end (the current month: now). */
export function mfaMonths(rows: { created_at: number; first_at: number | null; totp: number; keys: number; passkeys: number }[], now: number) {
  const j = new Date(now + JST);
  const months: { month: string; people: number; with_second_step: number; percent: number }[] = [];
  for (let i = MONTHS - 1; i >= 0; i--) {
    const y = j.getUTCFullYear(), m = j.getUTCMonth() - i;
    const start = Date.UTC(y, m, 1) - JST;
    const end = Math.min(Date.UTC(y, m + 1, 1) - JST, now + 1);
    const label = new Date(start + JST).toISOString().slice(0, 7);
    const people = rows.filter((r) => r.created_at < end).length;
    const on = rows.filter((r) => r.created_at < end && r.first_at != null && r.first_at < end).length;
    months.push({ month: label, people, with_second_step: on, percent: people ? Math.round((on / people) * 1000) / 10 : 0 });
  }
  const now_ = months[months.length - 1]!;
  return {
    months,
    now: {
      people: now_.people,
      with_second_step: now_.with_second_step,
      percent: now_.percent,
      authenticator_app: rows.filter((r) => !!r.totp).length,
      security_key: rows.filter((r) => !!r.keys).length,
      passkey: rows.filter((r) => !!r.passkeys).length,
    },
  };
}

export function secondFactorRoutes(app: Hono<App>) {
  // The Security screen: every second step at a glance.
  app.get("/api/second-factor", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const r = await rowOf(c, id);
    if (!r) return unauthorized(c);
    const k = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM security_key WHERE account_id = ?").bind(id).first<{ n: number }>();
    const p = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM passkey WHERE account_id = ?").bind(id).first<{ n: number }>();
    return c.json({ security_keys: k?.n ?? 0, totp: !!r.totp_enc, totp_at: r.totp_at, backup_codes: codesOf(r).length, passkeys: p?.n ?? 0 });
  });

  // #5699 (CISA Secure by Design goal 1): the operator sees, month by month, how many people have a second step
  // or a passkey. Totals only: no account, no email, no address. Read with an admin key (scope accounts).
  app.get("/api/admin/mfa", requireAdmin("accounts"), async (c) => {
    const rows = (await c.env.DB.prepare(MFA_SQL).all<{ created_at: number; first_at: number | null; totp: number; keys: number; passkeys: number }>()).results;
    return c.json(mfaMonths(rows, Date.now()));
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
      .bind(await seal(c.get("cfg"), secret, id), Date.now(), id)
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
    const secret = await unseal(c.get("cfg"), r.totp_pending, id).catch(() => null);
    if (secret === null) return c.json({ error: "setup expired" }, 400);
    const st = /^\d{6}$/.test(code) ? await totpStep(secret, code, null) : null;
    if (st === null) {
      await audit(c, id, "totp_enable_fail");
      return c.json({ error: "wrong code" }, 400);
    }
    const codes = backupCodes();
    const res = await c.env.DB.prepare(
      "UPDATE account SET totp_enc = totp_pending, totp_at = ?, totp_step = ?, totp_pending = NULL, totp_pending_at = NULL, backup_codes = ? WHERE id = ? AND totp_pending = ? AND totp_enc IS NULL",
    )
      .bind(Date.now(), st, await hashCodes(c.get("cfg"), codes), id, r.totp_pending)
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
      .bind(await hashCodes(c.get("cfg"), codes), id)
      .run();
    if (!res.meta.changes) return c.json({ error: "no second step" }, 400);
    await audit(c, id, "backup_codes_new");
    await notifyAccount(c, id, "backup_codes_new");
    return c.json({ backup_codes: codes });
  });
}
