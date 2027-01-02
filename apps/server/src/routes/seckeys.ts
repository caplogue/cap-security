// ---------- security keys: the second step of a master-password sign-in ----------
// An account with at least one security key, or an authenticator app (../second.ts), does not get
// a session from POST /api/login alone. The answer is
// { second_factor: { challenge_id, kinds, options?, approve_url, match } } (kinds: "security_key", "totp",
// "backup"; options only with a key) and the sign-in is finished by one of:
//   - POST /api/login/2fa { challenge_id, credential }   the web vault, which can talk to the key
//   - POST /api/login/2fa { challenge_id, kind: "totp" | "backup", code }   a code from the app, or a backup code
//   - the CLI and the extension cannot (the key is bound to this site), so they
//     show a link to /#approve=<challenge_id>. The owner opens it, sees which
//     device and address is signing in, touches the key there
//     (POST /api/login/2fa/:id/approve), and the CLI or extension collects the
//     session with POST /api/login/2fa { challenge_id } (no credential = poll).
//     The approve page also takes a code from the app or a backup code.
//     Number matching (audit T-29): the device that started the sign-in shows a
//     2-digit number (second_factor.match); the approve page shows three numbers
//     and the owner must pick that one ({ match } in the approve body). A wrong or
//     missing number counts as a wrong answer, so a push someone was talked into
//     approving fails unless they also read the number off the attacker's screen.
//     The page shows only a coarse place (city, country) and the browser and OS.
// A pending sign-in lives 5 minutes, is used once and is dropped after 5 wrong
// answers. Adding or removing a key needs the master password (AK) again, so a
// stolen session alone cannot switch the second step off or lock the owner out.
// World ID (#568, ../worldid.ts) is one more answer next to a key ({ kind: "world_id", result } after
// POST /api/login/2fa/world-id gave the signed request); never on an account without a key.
// Signing in with a passkey skips the second step (it is already two factors);
// the recovery-code reset removes the keys (it is the way back when a key is lost).

import { notifyAccount } from "../notify.ts";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { type Hono } from "hono";
import { fromB64url, toB64url, utf8 } from "@cap/core/encoding";
import { POLICY, relyingParty } from "../config.ts";
import { b64Bytes, matchesAuth, randomBelow, randomToken } from "../util.ts";
import { withFirst } from "../first.ts";
import { type App, audit, type C, claimAttempt, failAttempt, ipOf, isDisabled, json, loginKeys, newSession, overLimit, perIpKey, requireSession, tooManyAttempts, unauthorized } from "../http.ts";
import { keyOnlyRefusal } from "./keyonly.ts";
import { keyTransports, reportedTransports } from "../transports.ts";
import { checkTotp, codeKinds, dropBackupIfAlone, useBackup } from "../second.ts";
import { verifyWorldIdAnswer, worldIdOn } from "../worldid.ts";
import { deviceIdsShown, deviceIdsStatement, enrollDevice, verifyDevice } from "../logindevice.ts";

const MAX_KEYS = 10;
const MAX_FAILS = 5;
/** polls of a pending sign-in allowed per ip per window (every 2 s for 5 minutes is 150) */
const POLL_MAX_PER_IP = 400;
const ID_RE = /^[A-Za-z0-9_-]{43}$/;

type KeyRow = { credential_id: string; public_key: string; sign_count: number; transports: string };
type Pending = {
  id: string; account_id: string; challenge: string; ip: string | null; ua: string | null; created_at: number; expires_at: number; approved_at: number | null; fails: number;
  match: number | null; choices: string | null; place: string | null; pub_jwk: string | null;
};

const rand = randomBelow;

/** The number to match (10..99) and three choices in random order: it and two other numbers. */
export function matchNumbers(): { match: number; choices: number[] } {
  const match = 10 + rand(90);
  const set = new Set([match]);
  while (set.size < 3) set.add(10 + rand(90));
  const choices = [...set];
  for (let i = choices.length - 1; i > 0; i--) {
    const j = rand(i + 1);
    [choices[i], choices[j]] = [choices[j]!, choices[i]!];
  }
  return { match, choices };
}

/** "Chrome on Windows": the browser and the OS of a user agent, nothing finer (no versions). */
export function shortUa(ua: string | null): string | null {
  if (!ua) return null;
  const browser =
    /\bEdg(e|A|iOS)?\//.test(ua) ? "Edge"
    : /\b(OPR|Opera)\//.test(ua) ? "Opera"
    : /\bFirefox\/|\bFxiOS\//.test(ua) ? "Firefox"
    : /\bSamsungBrowser\//.test(ua) ? "Samsung Internet"
    : /\bChrome\/|\bCriOS\//.test(ua) ? "Chrome"
    : /\bSafari\//.test(ua) ? "Safari"
    : /^node\b|\bnode-fetch\b|\bundici\b/i.test(ua) ? "command line"
    : null;
  const os =
    /\b(iPhone|iPad|iPod)\b/.test(ua) ? "iOS"
    : /\bAndroid\b/.test(ua) ? "Android"
    : /\bWindows\b/.test(ua) ? "Windows"
    : /\bMac OS X\b|\bMacintosh\b/.test(ua) ? "macOS"
    : /\bCrOS\b/.test(ua) ? "ChromeOS"
    : /\bLinux\b/.test(ua) ? "Linux"
    : null;
  if (!browser && !os) return "unknown";
  return browser && os ? `${browser} on ${os}` : (browser ?? os)!;
}

/** An address cut down to its network: 203.0.113.x, 2001:db8:1::/48. */
export function coarseIp(ip: string | null): string | null {
  if (!ip || ip === "unknown") return null;
  const v4 = /^(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
  if (v4) return `${v4[1]}.x`;
  if (ip.includes(":")) return `${ip.split(":").slice(0, 3).join(":")}::/48`;
  return ip; // "onion" (through the Tor relay) and the like say nothing finer anyway
}

/** "Osaka, JP" from Cloudflare's request data; null when it is not known (tests, the onion relay). */
function placeOf(c: C): string | null {
  const cf = (c.req.raw as { cf?: { city?: unknown; country?: unknown } }).cf;
  const parts = [cf?.city, cf?.country].filter((x): x is string => typeof x === "string" && !!x);
  return parts.length ? parts.join(", ").slice(0, 100) : null;
}

/** The account's security keys, as a statement (keysOf runs it; #3351: src/signin.ts sends it with the sign-in's other reads). */
export const keysStatement = (c: C, accountId: string): D1PreparedStatement =>
  c.env.DB.prepare("SELECT credential_id, public_key, sign_count, transports FROM security_key WHERE account_id = ?").bind(accountId);
async function keysOf(c: C, accountId: string): Promise<KeyRow[]> {
  const { results } = await keysStatement(c, accountId).all<KeyRow>();
  return results;
}

/**
 * The keys that may answer the second step (#4514): the security keys registered for it, and the account's YubiKeys
 * registered for opening the vault. Such a key signs in on its own (it is asked for more there: PIN + PRF), so taking
 * its touch beside the master password lets nobody in who could not get in before. Without this the owner of two
 * registered YubiKeys was told "cancelled or timed out" by the phone: neither was the key the request named.
 * Whether there IS a second step is still decided by security_key alone (keysOf). This device's own passkeys
 * (kind 'platform') do not count: they may be synced, and this step means a key in the hand.
 */
async function answerKeysOf(c: C, accountId: string): Promise<KeyRow[]> {
  const { results } = await c.env.DB.prepare(
    `SELECT credential_id, public_key, sign_count, transports FROM security_key WHERE account_id = ?1
     UNION ALL
     SELECT credential_id, public_key, sign_count, transports FROM passkey WHERE account_id = ?1 AND kind = 'security_key'
       AND EXISTS (SELECT 1 FROM security_key WHERE account_id = ?1)
       AND credential_id NOT IN (SELECT credential_id FROM security_key WHERE account_id = ?1)`,
  )
    .bind(accountId)
    .all<KeyRow>();
  return results;
}
const allowOf = (keys: KeyRow[]) => keys.map((k) => ({ id: k.credential_id, transports: keyTransports(k.transports).transports }));
/** #4514: the keys whose transports were never recorded (asked as "nfc, usb"): the page widens these on a second try. */
const unknownReach = (keys: KeyRow[]) => keys.filter((k) => !keyTransports(k.transports).known).map((k) => k.credential_id);
/** The request for the second step. userVerification stays "discouraged": the master password came first. */
async function keyRequest(rpID: string, keys: KeyRow[], challenge?: Uint8Array<ArrayBuffer>) {
  const options = await generateAuthenticationOptions({
    rpID,
    ...(challenge ? { challenge } : {}),
    allowCredentials: allowOf(keys),
    userVerification: "discouraged",
  });
  const wider = unknownReach(keys);
  return wider.length ? { ...options, wider } : options;
}

/**
 * Called by POST /api/login after the master password was right. Null when the
 * account has no security key (the caller hands out the session), else the
 * body that asks for the key.
 */
export async function startSecondStep(c: C, accountId: string, now: number, pubJwk: string | null): Promise<Record<string, unknown> | null> {
  const keys = await keysOf(c, accountId);
  const kinds = kindsOf(c, keys.length, await codeKinds(c, accountId), await worldIdOn(c, accountId, keys.length));
  if (!kinds.length) return null;
  const rp = relyingParty(c.get("cfg"), c.req.url);
  const options = keys.length
    ? await keyRequest(rp.rpID, await answerKeysOf(c, accountId))
    : null;
  const id = toB64url(randomToken());
  const challenge = options?.challenge ?? toB64url(randomToken());
  const { match, choices } = matchNumbers();
  const wrote = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM login_pending WHERE expires_at < ?").bind(now),
    c.env.DB.prepare("INSERT INTO login_pending (id, account_id, challenge, ip, ua, created_at, expires_at, match, choices, place, pub_jwk) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(
      id, accountId, challenge, ipOf(c), (c.req.header("user-agent") ?? "").slice(0, 200), now, now + POLICY.challengeMs,
      match, choices.join(","), placeOf(c), pubJwk,
    ),
    // #5584: the registered devices that may finish this sign-in with their own signature (../logindevice.ts)
    deviceIdsStatement(c, accountId),
  ]);
  // device_challenge: what a device signs (to finish, or to be registered); absent where devices are not taken
  const devices = deviceIdsShown(c, wrote[2]?.results as { id: string }[] | undefined);
  await audit(c, accountId, "login_second_step");
  return {
    second_factor: { challenge_id: id, kinds, ...(options ? { options } : {}), approve_url: `${rp.origin}/#approve=${id}`, match, ...(devices ? { devices, device_challenge: challenge } : {}) },
  };
}

async function pendingOf(c: C, id: unknown): Promise<Pending | null> {
  if (typeof id !== "string" || !ID_RE.test(id)) return null;
  const row = await c.env.DB.prepare("SELECT * FROM login_pending WHERE id = ?").bind(id).first<Pending>();
  return row && row.expires_at >= Date.now() ? row : null;
}

/**
 * A touch of one of the account's keys (answerKeysOf) over `challenge`. True when the signature is right; the
 * key's counter is then moved on. Shared by the sign-in's second step and #5864 (the recovery code made again).
 */
export async function keySignatureOk(c: C, accountId: string, challenge: string, credential: unknown): Promise<boolean> {
  const rp = relyingParty(c.get("cfg"), c.req.url);
  const credId = typeof (credential as { id?: unknown } | null)?.id === "string" ? (credential as { id: string }).id : "";
  const key = credId ? ((await answerKeysOf(c, accountId)).find((k) => k.credential_id === credId) ?? null) : null;
  let v = null;
  if (key) {
    try {
      v = await verifyAuthenticationResponse({
        response: credential as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
        expectedChallenge: challenge,
        expectedOrigin: rp.origin,
        expectedRPID: rp.rpID,
        credential: { id: key.credential_id, publicKey: fromB64url(key.public_key), counter: key.sign_count },
        requireUserVerification: false,
      });
    } catch {
      v = null;
    }
  }
  if (!key || !v?.verified) return false;
  // the row is in one of the two tables; the counter is kept in the one that has it
  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE security_key SET sign_count = ?, last_used_at = ? WHERE credential_id = ? AND account_id = ?").bind(v.authenticationInfo.newCounter, Date.now(), key.credential_id, accountId),
    c.env.DB.prepare("UPDATE passkey SET sign_count = ? WHERE credential_id = ? AND account_id = ?").bind(v.authenticationInfo.newCounter, key.credential_id, accountId),
  ]);
  return true;
}

/** #5864: the request to touch a key with, for a signed-in operation that asks for the second step. Null without keys. */
export async function keyStepOptions(c: C, accountId: string): Promise<Awaited<ReturnType<typeof keyRequest>> | null> {
  if (!(await keysOf(c, accountId)).length) return null;
  return keyRequest(relyingParty(c.get("cfg"), c.req.url).rpID, await answerKeysOf(c, accountId));
}

/** Checks a key's signature for the pending sign-in. Counts a wrong answer (and drops the row after MAX_FAILS). */
async function verifyKey(c: C, p: Pending, credential: unknown): Promise<boolean> {
  if (!(await keySignatureOk(c, p.account_id, p.challenge, credential))) {
    await countFail(c, p);
    await audit(c, p.account_id, "login_key_fail");
    return false;
  }
  return true;
}

/** A code from the authenticator app or a backup code for the pending sign-in. Counts a wrong answer like verifyKey. */
async function verifyCode(c: C, p: Pending, kind: unknown, code: unknown): Promise<boolean> {
  const ok = kind === "totp" ? await checkTotp(c, p.account_id, code) : kind === "backup" ? await useBackup(c, p.account_id, code) : false;
  if (!ok) {
    await countFail(c, p);
    await audit(c, p.account_id, kind === "backup" ? "login_backup_fail" : "login_totp_fail");
    return false;
  }
  await audit(c, p.account_id, kind === "backup" ? "login_backup_used" : "login_totp");
  return true;
}

/** One more wrong answer for the pending sign-in (the row is dropped at MAX_FAILS). */
async function countFail(c: C, p: Pending): Promise<void> {
  await c.env.DB.prepare(p.fails + 1 >= MAX_FAILS ? "DELETE FROM login_pending WHERE id = ?" : "UPDATE login_pending SET fails = fails + 1 WHERE id = ?").bind(p.id).run();
}

/**
 * The second steps the account can finish a sign-in with. Empty = none (no session is held back for it).
 * REQUIRE_SECOND_FACTOR=hardware (ASVS V6.3.3, L3): the app's codes do not count, so an account with only the
 * app has none (it gets an enroll-only session and adds a key). Backup codes only next to a step that counts.
 */
export function kindsOf(c: C, keys: number, codes: { totp: boolean; backup: number }, worldId = false): SecondKindName[] {
  const hardware = c.get("cfg").requireSecondFactor === "hardware";
  const totp = codes.totp && !hardware;
  // World ID only next to a key, and not under "hardware" (a proof from World App is not bound to this site)
  const wid = worldId && !!keys && !hardware;
  if (!keys && !totp) return [];
  return [
    ...(keys ? ["security_key" as const] : []), ...(wid ? ["world_id" as const] : []), ...(totp ? ["totp" as const] : []), ...(codes.backup ? ["backup" as const] : []),
  ];
}
type SecondKindName = "security_key" | "world_id" | "totp" | "backup";

/** World ID as the answer: refused under "hardware"; the audit names it like the other kinds. */
async function verifyWorld(c: C, p: Pending, result: unknown): Promise<boolean> {
  const ok = c.get("cfg").requireSecondFactor !== "hardware" && (await verifyWorldIdAnswer(c, p, result));
  if (!ok) {
    await countFail(c, p);
    await audit(c, p.account_id, "login_world_id_fail");
    return false;
  }
  await audit(c, p.account_id, "login_world_id");
  return true;
}

/** #5584: a registered device's signature over this sign-in's challenge (../logindevice.ts). */
async function verifyRegistered(c: C, p: Pending, deviceId: unknown, signature: unknown): Promise<boolean> {
  if (!(await verifyDevice(c, p, deviceId, signature))) {
    await countFail(c, p);
    await audit(c, p.account_id, "login_device_fail");
    return false;
  }
  await audit(c, p.account_id, "login_device");
  return true;
}

/** A key's signature, or a code (body.kind = "totp" | "backup"). The app's code is refused under REQUIRE_SECOND_FACTOR=hardware. */
const verifyAnswer = (c: C, p: Pending, b: Record<string, unknown> | null) =>
  b?.kind === "device" ? verifyRegistered(c, p, b.device_id, b.signature)
  : b?.kind === "totp" && c.get("cfg").requireSecondFactor === "hardware"
    ? verifyCode(c, p, "none", b.code)
    : b?.kind === "world_id" ? verifyWorld(c, p, b.result)
    : b?.kind === "totp" || b?.kind === "backup" ? verifyCode(c, p, b.kind, b.code) : verifyKey(c, p, b?.credential);

/** Ends the pending sign-in with a session. The row is deleted first, so two callers cannot both get one. */
async function finish(c: C, p: Pending, now: number, include?: unknown, enroll?: unknown): Promise<Response> {
  const gone = await c.env.DB.prepare("DELETE FROM login_pending WHERE id = ? RETURNING account_id").bind(p.id).first<{ account_id: string }>();
  if (!gone) return c.json({ error: "challenge expired" }, 400);
  const acct = await c.env.DB.prepare("SELECT email, wrapped_vk, key_only FROM account WHERE id = ?")
    .bind(p.account_id)
    .first<{ email: string; wrapped_vk: string; key_only: number }>();
  if (!acct) return c.json({ error: "challenge expired" }, 400);
  // #1656: key-only mode turned on while this sign-in waited for its second step: still no session
  if (acct.key_only) return keyOnlyRefusal(c);
  if (await isDisabled(c, p.account_id)) return c.json({ error: "account disabled" }, 403);
  const keys = await loginKeys(acct.email, ipOf(c));
  await c.env.DB.prepare("DELETE FROM login_limit WHERE key = ?").bind(keys[0]![0]).run();
  await audit(c, p.account_id, "login");
  // #5584: the device that passed the second step here asked to be registered (never on the "device" answer or a poll)
  const deviceId = await enrollDevice(c, p, enroll);
  // #3352: with `include`, what the app reads next comes in the same answer (src/first.ts)
  return c.json(
    await withFirst(c, { ...(await newSession(c, p.account_id, now, p.pub_jwk)), account_id: p.account_id, wrapped_vk: acct.wrapped_vk, ...(deviceId ? { device_id: deviceId } : {}) }, include, {
      accountId: p.account_id,
      enrollOnly: false,
      service: false,
    }),
  );
}

/** The master password check for adding and removing keys. Null when right, else the response. */
export async function needPassword(c: C, accountId: string, ak: Uint8Array | null, kind: string): Promise<Response | null> {
  if (!ak) return c.json({ error: "invalid request" }, 400);
  const row = await c.env.DB.prepare("SELECT auth_hash, pepper_ver FROM account WHERE id = ?").bind(accountId).first<{ auth_hash: string; pepper_ver: number }>();
  if (!row) return unauthorized(c);
  if (!(await matchesAuth(c.get("cfg"), ak, row.auth_hash, row.pepper_ver))) {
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
      return finish(c, p, now, b?.include);
    }
    const p = await pendingOf(c, b?.challenge_id);
    if (!p) return c.json({ error: "challenge expired" }, 400);
    const keys = await limitKeys(c, p);
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);
    if (!(await verifyAnswer(c, p, b))) {
      await failAttempt(c, keys, now);
      return c.json({ error: "invalid credentials" }, 401);
    }
    return finish(c, p, now, b?.include, b?.kind === "device" ? undefined : b?.enroll_device);
  });

  // what the approve page shows before the owner touches the key
  app.get("/api/login/2fa/:id", async (c) => {
    if (await overLimit(c, await perIpKey(c, "pre", c.req.param("id")), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const p = await pendingOf(c, c.req.param("id"));
    if (!p || p.approved_at) return c.json({ error: "challenge expired" }, 404);
    const rp = relyingParty(c.get("cfg"), c.req.url);
    const keys = await keysOf(c, p.account_id);
    const kinds = kindsOf(c, keys.length, await codeKinds(c, p.account_id), await worldIdOn(c, p.account_id, keys.length));
    const options = keys.length
      ? await keyRequest(rp.rpID, await answerKeysOf(c, p.account_id), fromB64url(p.challenge))
      : null;
    // coarse on purpose (audit T-29): enough to tell "not me", not a tracking record
    const choices = (p.choices ?? "").split(",").map(Number).filter((n) => Number.isInteger(n) && n > 0);
    return c.json({
      ip: coarseIp(p.ip), place: p.place, ua: shortUa(p.ua), created_at: p.created_at, expires_at: p.expires_at, kinds, choices, ...(options ? { options } : {}),
    });
  });

  app.post("/api/login/2fa/:id/approve", async (c) => {
    const now = Date.now();
    const p = await pendingOf(c, c.req.param("id"));
    if (!p || p.approved_at) return c.json({ error: "challenge expired" }, 404);
    const keys = await limitKeys(c, p);
    const wait = await claimAttempt(c, keys, now);
    if (wait) return tooManyAttempts(c, wait);
    const b = await json(c);
    // the number first: a wrong pick must not use up a backup code or the key's counter
    if (p.match === null || b?.match !== p.match) {
      await countFail(c, p);
      await failAttempt(c, keys, now);
      await audit(c, p.account_id, "login_match_fail");
      return c.json({ error: "wrong number" }, 401);
    }
    if (!(await verifyAnswer(c, p, b))) {
      await failAttempt(c, keys, now);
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
    const reach = reportedTransports((b.credential as { response?: { transports?: unknown } }).response?.transports);
    const res = await c.env.DB.prepare(
      "INSERT INTO security_key (credential_id, account_id, public_key, sign_count, name, created_at, transports) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
      .bind(cred.id, s.accountId, toB64url(cred.publicKey), cred.counter, name, Date.now(), reach.length ? JSON.stringify(reach) : "")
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
    // #568: World ID stands only next to a key: while it is on, the last key stays (turn World ID off first)
    const res = await c.env.DB.prepare(
      "DELETE FROM security_key WHERE account_id = ?1 AND credential_id = ?2 AND NOT (" +
        "(SELECT worldid_nullifier FROM account WHERE id = ?1) IS NOT NULL AND (SELECT COUNT(*) FROM security_key WHERE account_id = ?1) <= 1)",
    ).bind(s.accountId, c.req.param("id")).run();
    if (!res.meta.changes) {
      const there = await c.env.DB.prepare("SELECT 1 AS x FROM security_key WHERE account_id = ? AND credential_id = ?").bind(s.accountId, c.req.param("id")).first();
      return there ? c.json({ error: "turn world id off before removing the last security key" }, 409) : c.json({ error: "not found" }, 404);
    }
    await dropBackupIfAlone(c, s.accountId);
    await audit(c, s.accountId, "security_key_remove");
    await notifyAccount(c, s.accountId, "security_key_remove");
    return c.json({ ok: true });
  });
}
