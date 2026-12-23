// ---------- World ID 4.0: one more second step of a master-password sign-in (#568) ----------
// Next to a security key, never instead of one:
//   - an account with no security key cannot turn World ID on, and while it is on the last key cannot go
//   - turning it on and off needs the master password (AK) again, like adding and removing a key
//   - it only finishes the second step; it never opens the vault (the VK stays wrapped by the master password)
// The flow (IDKit, https://docs.world.org/world-id/idkit/integrate):
//   (a) the server signs a request context (rp_context: nonce, created_at, expires_at, signature) for the
//       action WORLDID_ACTION with the relying party's signing key. The key never leaves the server.
//   (b) the page asks World App for a proof with @worldcoin/idkit-core (QR / deep link), signal = what this
//       proof is for: the account id when turning it on, the pending sign-in's challenge id when signing in
//   (c) the server sends the result unchanged to the Developer Portal verify API and accepts it only when:
//       success, environment production, our action, our nonce (used once), signal_hash of our signal,
//       and every credential is Orb / Proof of Human / Selfie Check.
// Kept: the nullifier of the action only (a 256-bit number as a decimal string). The same person and action
// give the same nullifier, so a sign-in passes only when it matches the one kept when World ID was turned on.
// World ID does not say whether Orb and Selfie Check give the same nullifier: the page tells the owner to
// sign in with the same kind of credential they turned it on with.

import { signRequest } from "@worldcoin/idkit-core/signing";
import { hashSignal } from "@worldcoin/idkit-core/hashing";
import { type Hono } from "hono";
import type { WorldIdConfig } from "./config.ts";
import { notifyAccount } from "./notify.ts";
import { outFetch } from "./outbound.ts";
import { b64Bytes, randomToken } from "./util.ts";
import { toB64url } from "@cap/core/encoding";
import { type App, audit, type C, json, overLimit, perIpKey, requireSession, unauthorized } from "./http.ts";
import { POLICY } from "./config.ts";
import { needPassword } from "./routes/seckeys.ts";

/** The one action of this app in the Developer Portal. Changing it changes every nullifier (everyone turns World ID on again). */
export const WORLDID_ACTION = "cap-security-2fa";
/** Credentials that count: Orb (3.0 legacy), Proof of Human (4.0), Selfie Check ("face" is the verify API's old name for it). */
export const WORLDID_KINDS = ["orb", "proof_of_human", "selfie", "face"] as const;
const ENVIRONMENT = "production";
/** seconds the signed request is good for: the pending sign-in's 5 minutes */
const TTL_S = Math.floor(POLICY.challengeMs / 1000);
const ID_RE = /^[A-Za-z0-9_-]{43}$/;

/** What the page passes to IDKit.request: no secret in it (the signature, not the key). */
export type WorldIdRequest = {
  app_id: string;
  action: string;
  signal: string;
  environment: string;
  rp_context: { rp_id: string; nonce: string; created_at: number; expires_at: number; signature: string };
};

export function worldIdRequest(cfg: WorldIdConfig, signal: string): WorldIdRequest {
  const s = signRequest({ signingKeyHex: cfg.signingKey, action: WORLDID_ACTION, ttl: TTL_S });
  return {
    app_id: cfg.appId,
    action: WORLDID_ACTION,
    signal,
    environment: ENVIRONMENT,
    rp_context: { rp_id: cfg.rpId, nonce: s.nonce, created_at: s.createdAt, expires_at: s.expiresAt, signature: s.sig },
  };
}

/** A 0x hex or decimal 256-bit number as a decimal string; null when it is not one. */
export function decimalOf(v: unknown): string | null {
  if (typeof v !== "string" || !/^(0x[0-9a-fA-F]{1,64}|[0-9]{1,78})$/.test(v)) return null;
  const n = BigInt(v);
  return n < 2n ** 256n ? n.toString(10) : null;
}

const sameNumber = (a: unknown, b: string) => {
  const x = decimalOf(a);
  return x !== null && x === decimalOf(b);
};

export type WorldIdProof = { nullifier: string; kind: string };

/**
 * Checks an IDKit result for `nonce` and `signal`, then asks the verify API. Null = refused (any doubt).
 * The result goes to the verify API as it came (the API takes it without remapping).
 */
export async function checkWorldId(cfg: WorldIdConfig, result: unknown, nonce: string, signal: string): Promise<WorldIdProof | null> {
  if (!result || typeof result !== "object" || Array.isArray(result)) return null;
  const r = result as Record<string, unknown>;
  if (r.action !== WORLDID_ACTION || r.environment !== ENVIRONMENT || r.session_id !== undefined) return null;
  if (typeof r.nonce !== "string" || !sameNumber(r.nonce, nonce)) return null;
  const responses = Array.isArray(r.responses) ? (r.responses as Record<string, unknown>[]) : [];
  if (!responses.length || responses.length > 4) return null;
  const want = hashSignal(signal);
  for (const x of responses) {
    if (!x || typeof x !== "object") return null;
    if (!(WORLDID_KINDS as readonly string[]).includes(String(x.identifier))) return null;
    if (!sameNumber(x.signal_hash, want)) return null;
  }
  let answer: Record<string, unknown> | null = null;
  try {
    const res = await outFetch("worldid", `${cfg.verifyBase}/api/v4/verify/${encodeURIComponent(cfg.rpId)}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(result),
    });
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    answer = res.ok ? body : null;
  } catch {
    answer = null;
  }
  if (!answer || answer.success !== true || answer.environment !== ENVIRONMENT) return null;
  if (answer.action !== undefined && answer.action !== WORLDID_ACTION) return null;
  // the credential the portal says passed: one of ours, with its nullifier
  const results = Array.isArray(answer.results) ? (answer.results as Record<string, unknown>[]) : [];
  const passed = results.filter((x) => x && x.success === true);
  if (results.length && !passed.length) return null;
  for (const x of passed) if (!(WORLDID_KINDS as readonly string[]).includes(String(x.identifier))) return null;
  const first = passed[0];
  const nullifier = decimalOf(first?.nullifier ?? answer.nullifier);
  if (!nullifier) return null;
  const kind = String(first?.identifier ?? responses[0]!.identifier);
  return { nullifier, kind: kind === "face" ? "selfie" : kind };
}

type WorldIdRow = { worldid_nullifier: string | null; worldid_kind: string | null; worldid_at: number | null };

export async function worldIdOf(c: C, accountId: string): Promise<WorldIdRow | null> {
  return c.env.DB.prepare("SELECT worldid_nullifier, worldid_kind, worldid_at FROM account WHERE id = ?").bind(accountId).first<WorldIdRow>();
}

/** Is World ID a second step this account can use now (configured, turned on, a key next to it)? */
export async function worldIdOn(c: C, accountId: string, keys: number): Promise<boolean> {
  if (!c.get("cfg").worldId || !keys) return false;
  return !!(await worldIdOf(c, accountId))?.worldid_nullifier;
}

const keyCount = async (c: C, accountId: string) =>
  (await c.env.DB.prepare("SELECT COUNT(*) AS n FROM security_key WHERE account_id = ?").bind(accountId).first<{ n: number }>())?.n ?? 0;

/**
 * The answer of a pending sign-in: the nonce handed out for it is taken first (used once, also when the
 * proof is wrong), then the proof must carry that nonce, the challenge id as signal and the kept nullifier.
 */
export async function verifyWorldIdAnswer(c: C, p: { id: string; account_id: string }, result: unknown): Promise<boolean> {
  const cfg = c.get("cfg").worldId;
  if (!cfg) return false;
  // read, then take it only if it is still the same (RETURNING gives the new value, NULL): one caller wins
  const taken = await c.env.DB.prepare("SELECT l.wid_nonce, a.worldid_nullifier AS kept FROM login_pending l JOIN account a ON a.id = l.account_id WHERE l.id = ?")
    .bind(p.id)
    .first<{ wid_nonce: string | null; kept: string | null }>();
  if (!taken?.wid_nonce) return false;
  const used = await c.env.DB.prepare("UPDATE login_pending SET wid_nonce = NULL WHERE id = ? AND wid_nonce = ?").bind(p.id, taken.wid_nonce).run();
  if (!used.meta.changes || !taken.kept || !(await keyCount(c, p.account_id))) return false;
  const proof = await checkWorldId(cfg, result, taken.wid_nonce, p.id);
  return !!proof && proof.nullifier === taken.kept;
}

export function worldIdRoutes(app: Hono<App>) {
  // the request context for a pending sign-in (the sign-in page and the approve page): signal = the challenge id
  app.post("/api/login/2fa/world-id", async (c) => {
    const b = await json(c);
    const id = typeof b?.challenge_id === "string" && ID_RE.test(b.challenge_id) ? b.challenge_id : "";
    if (await overLimit(c, await perIpKey(c, "wid", id), POLICY.preloginMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const cfg = c.get("cfg").worldId;
    const p = id
      ? await c.env.DB.prepare("SELECT id, account_id, expires_at, approved_at FROM login_pending WHERE id = ?").bind(id).first<{ id: string; account_id: string; expires_at: number; approved_at: number | null }>()
      : null;
    if (!p || p.expires_at < Date.now() || p.approved_at) return c.json({ error: "challenge expired" }, 400);
    if (!cfg || c.get("cfg").requireSecondFactor === "hardware" || !(await worldIdOn(c, p.account_id, await keyCount(c, p.account_id)))) {
      return c.json({ error: "world id is not on for this account" }, 400);
    }
    const req = worldIdRequest(cfg, p.id);
    await c.env.DB.prepare("UPDATE login_pending SET wid_nonce = ? WHERE id = ?").bind(req.rp_context.nonce, p.id).run();
    return c.json({ request: req });
  });

  app.get("/api/world-id", requireSession, async (c) => {
    const r = await worldIdOf(c, c.get("session").accountId);
    if (!r) return unauthorized(c);
    return c.json({ available: !!c.get("cfg").worldId, enabled: !!r.worldid_nullifier, kind: r.worldid_kind, enabled_at: r.worldid_at });
  });

  // 1. turning it on: master password again, a security key already there; signal = the account id
  app.post("/api/world-id/options", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const cfg = c.get("cfg").worldId;
    if (!cfg) return c.json({ error: "world id is not available" }, 404);
    const bad = await needPassword(c, id, b64Bytes((await json(c))?.ak, 32), "world_id_add");
    if (bad) return bad;
    if (!(await keyCount(c, id))) return c.json({ error: "add a security key first" }, 409);
    if ((await worldIdOf(c, id))?.worldid_nullifier) return c.json({ error: "world id already on" }, 409);
    const req = worldIdRequest(cfg, id);
    const chId = toB64url(randomToken());
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(now),
      c.env.DB.prepare("INSERT INTO webauthn_challenge (id, kind, account_id, email, challenge, prf_salts, expires_at) VALUES (?, 'world_id', ?, NULL, ?, '{}', ?)").bind(
        chId, id, req.rp_context.nonce, now + POLICY.challengeMs,
      ),
    ]);
    return c.json({ challenge_id: chId, request: req });
  });

  // 2. the proof from World App: keeps its nullifier
  app.post("/api/world-id", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const cfg = c.get("cfg").worldId;
    if (!cfg) return c.json({ error: "world id is not available" }, 404);
    const b = await json(c);
    const chId = typeof b?.challenge_id === "string" && ID_RE.test(b.challenge_id) ? b.challenge_id : "";
    const ch = await c.env.DB.prepare("DELETE FROM webauthn_challenge WHERE id = ? AND kind = 'world_id' RETURNING account_id, challenge, expires_at")
      .bind(chId)
      .first<{ account_id: string; challenge: string; expires_at: number }>();
    if (!ch || ch.account_id !== id || ch.expires_at < Date.now()) return c.json({ error: "challenge expired" }, 400);
    const proof = await checkWorldId(cfg, b?.result, ch.challenge, id);
    if (!proof) {
      await audit(c, id, "world_id_add_fail");
      return c.json({ error: "world id verification failed" }, 400);
    }
    // only next to a key, and not over one already kept
    const res = await c.env.DB.prepare(
      "UPDATE account SET worldid_nullifier = ?1, worldid_kind = ?2, worldid_at = ?3 WHERE id = ?4 AND worldid_nullifier IS NULL AND EXISTS (SELECT 1 FROM security_key WHERE account_id = ?4)",
    )
      .bind(proof.nullifier, proof.kind, Date.now(), id)
      .run();
    if (!res.meta.changes) return c.json({ error: "add a security key first" }, 409);
    await audit(c, id, "world_id_add");
    await notifyAccount(c, id, "world_id_add");
    return c.json({ ok: true, kind: proof.kind }, 201);
  });

  app.post("/api/world-id/remove", requireSession, async (c) => {
    const id = c.get("session").accountId;
    const bad = await needPassword(c, id, b64Bytes((await json(c))?.ak, 32), "world_id_remove");
    if (bad) return bad;
    const res = await c.env.DB.prepare("UPDATE account SET worldid_nullifier = NULL, worldid_kind = NULL, worldid_at = NULL WHERE id = ? AND worldid_nullifier IS NOT NULL").bind(id).run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, id, "world_id_remove");
    await notifyAccount(c, id, "world_id_remove");
    return c.json({ ok: true });
  });
}
