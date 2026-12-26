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

// ---------- why a proof was refused: one line for Workers Logs (#2473) ----------
// The page says only "could not be verified"; the line says which check said no and the shape of what came,
// so one try is enough to find the cause. Never in it: the proof, a nullifier, the nonce, the signal, a
// signal hash, the account, an address. Only names of fields, counts, yes/no, the credential's name, the
// HTTP status and the verify API's own code / detail text (long numbers in it are cut out).

/** Which check refused it ("ok" = passed). The names are what the log is searched by. */
export type WorldIdWhy =
  | "ok"
  | "not_object" | "action" | "environment" | "session_id" | "nonce_type" | "nonce_mismatch" // the result itself
  | "responses_count" | "response_shape" | "identifier" | "signal_hash" // its credentials
  | "portal_fetch" | "portal_http" | "portal_not_json" | "portal_success" | "portal_environment" | "portal_action" // the verify API
  | "results_none_passed" | "results_identifier" | "nullifier_form" // what the verify API says passed
  | "no_nonce" | "nonce_taken" | "not_on" | "no_key" | "nullifier_mismatch"; // a sign-in only

export type WorldIdShape = Record<string, unknown>;

/** A short word from outside: letters, digits, _ . - only, cut at `max`; a run of 12+ hex digits (a number put where a name belongs) taken out. */
const word = (v: unknown, max = 32): string | null =>
  typeof v === "string" ? v.slice(0, max).replace(/[^A-Za-z0-9_.-]/g, "?").replace(/(0x)?[0-9a-fA-F]{12,}/g, "(n)") : v === undefined ? null : `(${v === null ? "null" : Array.isArray(v) ? "array" : typeof v})`;
/** Free text from the verify API: cut at 200, and any run of 12+ hex digits / digits (a number that could be a proof or nullifier) taken out. */
const text = (v: unknown): string | null =>
  typeof v === "string" ? v.slice(0, 200).replace(/(0x)?[0-9a-fA-F]{12,}/g, "(n)").replace(/[^\x20-\x7e]/g, "?") : v === undefined ? null : `(${typeof v})`;
/** The names of an object's fields (never the values), at most 24. */
const names = (v: unknown): string[] | null =>
  v && typeof v === "object" && !Array.isArray(v) ? Object.keys(v).slice(0, 24).map((k) => word(k, 40)!).sort() : null;
/** How a number is written: 0x hex, decimal, or not a number we take. Never the number. */
const form = (v: unknown): string =>
  v === undefined ? "none" : typeof v !== "string" ? `(${typeof v})` : /^0x[0-9a-fA-F]+$/.test(v) ? (decimalOf(v) ? "hex" : "hex_too_long") : /^[0-9]+$/.test(v) ? (decimalOf(v) ? "dec" : "dec_too_long") : "other";

/** The shape of an IDKit result, compared with what was asked (`nonce`, `signal`): no value of the proof in it. */
export function worldIdResultShape(result: unknown, nonce: string, signal: string): WorldIdShape {
  if (!result || typeof result !== "object" || Array.isArray(result)) return { result: result === null ? "null" : Array.isArray(result) ? "array" : typeof result };
  const r = result as Record<string, unknown>;
  const want = hashSignal(signal);
  const none = hashSignal("");
  const list = Array.isArray(r.responses) ? (r.responses as unknown[]) : null;
  return {
    pv: word(r.protocol_version, 8),
    keys: names(r),
    action: r.action === undefined ? "none" : r.action === WORLDID_ACTION ? "ours" : "other",
    env: word(r.environment, 16),
    session: r.session_id !== undefined,
    nonce: typeof r.nonce !== "string" ? word(r.nonce) : sameNumber(r.nonce, nonce) ? "ours" : `other_${form(r.nonce)}`,
    n: list ? list.length : word(r.responses),
    responses: (list ?? []).slice(0, 4).map((x) => {
      if (!x || typeof x !== "object" || Array.isArray(x)) return { item: typeof x };
      const i = x as Record<string, unknown>;
      return {
        id: word(i.identifier),
        keys: names(i),
        // ours = the hash of what this proof is for; empty = the hash of no signal (a proof bound to nothing)
        signal: i.signal_hash === undefined ? "none" : sameNumber(i.signal_hash, want) ? "ours" : sameNumber(i.signal_hash, none) ? "empty" : decimalOf(i.signal_hash) === "0" ? "zero" : `other_${form(i.signal_hash)}`,
        nullifier: form(i.nullifier),
        proof: Array.isArray(i.proof) ? `array${i.proof.length}` : typeof i.proof,
        schema: typeof i.issuer_schema_id === "number" ? i.issuer_schema_id : word(i.issuer_schema_id),
      };
    }),
  };
}

/** The shape of the verify API's answer: status, its code / detail text, which credentials it says passed. */
function portalShape(status: number, body: unknown): WorldIdShape {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { http: status, body: body === null ? "not_json" : Array.isArray(body) ? "array" : typeof body };
  const a = body as Record<string, unknown>;
  const list = Array.isArray(a.results) ? (a.results as unknown[]) : null;
  return {
    http: status,
    keys: names(a),
    success: typeof a.success === "boolean" ? a.success : word(a.success),
    code: word(a.code, 64),
    detail: text(a.detail),
    message: text(a.message),
    attribute: word(a.attribute, 40),
    env: word(a.environment, 16),
    action: a.action === undefined ? "none" : a.action === WORLDID_ACTION ? "ours" : "other",
    nullifier: form(a.nullifier),
    n: list ? list.length : word(a.results),
    results: (list ?? []).slice(0, 4).map((x) => {
      if (!x || typeof x !== "object" || Array.isArray(x)) return { item: typeof x };
      const i = x as Record<string, unknown>;
      return {
        id: word(i.identifier),
        keys: names(i),
        success: typeof i.success === "boolean" ? i.success : word(i.success),
        code: word(i.code, 64),
        detail: text(i.detail),
        attribute: word(i.attribute, 40),
        nullifier: form(i.nullifier),
      };
    }),
  };
}

/** The line: {"worldid": "<where>", "why": "<check>", "result": {…}, "portal": {…}}. Search Workers Logs for the field `worldid`. */
export const worldIdLogLine = (where: "enable" | "signin", why: WorldIdWhy, shape: WorldIdShape = {}): string => JSON.stringify({ worldid: where, why, ...shape });

type Judged = { proof: WorldIdProof | null; why: WorldIdWhy; shape: WorldIdShape };

/**
 * Checks an IDKit result for `nonce` and `signal`, then asks the verify API. proof null = refused (any doubt);
 * `why` names the check that refused it and `shape` is what the log line carries (no secret value).
 * The result goes to the verify API as it came (the API takes it without remapping).
 */
export async function judgeWorldId(cfg: WorldIdConfig, result: unknown, nonce: string, signal: string): Promise<Judged> {
  const shape: WorldIdShape = { result: worldIdResultShape(result, nonce, signal) };
  const no = (why: WorldIdWhy): Judged => ({ proof: null, why, shape });
  if (!result || typeof result !== "object" || Array.isArray(result)) return no("not_object");
  const r = result as Record<string, unknown>;
  if (r.action !== WORLDID_ACTION) return no("action");
  if (r.environment !== ENVIRONMENT) return no("environment");
  if (r.session_id !== undefined) return no("session_id");
  if (typeof r.nonce !== "string") return no("nonce_type");
  if (!sameNumber(r.nonce, nonce)) return no("nonce_mismatch");
  const responses = Array.isArray(r.responses) ? (r.responses as Record<string, unknown>[]) : [];
  if (!responses.length || responses.length > 4) return no("responses_count");
  const want = hashSignal(signal);
  for (const x of responses) {
    if (!x || typeof x !== "object") return no("response_shape");
    if (!(WORLDID_KINDS as readonly string[]).includes(String(x.identifier))) return no("identifier");
    if (!sameNumber(x.signal_hash, want)) return no("signal_hash");
  }
  let res: Response;
  try {
    res = await outFetch("worldid", `${cfg.verifyBase}/api/v4/verify/${encodeURIComponent(cfg.rpId)}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(result),
    });
  } catch (e) {
    // our own outFetch messages (timeout, paused, not an allowed host) or the runtime's network error
    shape.portal = { error: e instanceof Error ? `${word(e.name)}: ${text(e.message)}` : typeof e };
    return no("portal_fetch");
  }
  let body: Record<string, unknown> | null;
  try {
    body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  } catch (e) {
    shape.portal = { http: res.status, error: e instanceof Error ? `${word(e.name)}: ${text(e.message)}` : typeof e };
    return no("portal_fetch");
  }
  shape.portal = portalShape(res.status, body);
  if (!res.ok) return no("portal_http");
  const answer = body;
  if (!answer) return no("portal_not_json");
  if (answer.success !== true) return no("portal_success");
  if (answer.environment !== ENVIRONMENT) return no("portal_environment");
  if (answer.action !== undefined && answer.action !== WORLDID_ACTION) return no("portal_action");
  // the credential the portal says passed: one of ours, with its nullifier
  const results = Array.isArray(answer.results) ? (answer.results as Record<string, unknown>[]) : [];
  const passed = results.filter((x) => x && x.success === true);
  if (results.length && !passed.length) return no("results_none_passed");
  for (const x of passed) if (!(WORLDID_KINDS as readonly string[]).includes(String(x.identifier))) return no("results_identifier");
  const first = passed[0];
  const nullifier = decimalOf(first?.nullifier ?? answer.nullifier);
  if (!nullifier) return no("nullifier_form");
  const kind = String(first?.identifier ?? responses[0]!.identifier);
  return { proof: { nullifier, kind: kind === "face" ? "selfie" : kind }, why: "ok", shape };
}

/** Turning World ID on: judgeWorldId with its line written (a sign-in's line is written by verifyWorldIdAnswer). */
export async function checkWorldId(cfg: WorldIdConfig, result: unknown, nonce: string, signal: string): Promise<WorldIdProof | null> {
  const j = await judgeWorldId(cfg, result, nonce, signal);
  console.log(worldIdLogLine("enable", j.why, j.shape));
  return j.proof;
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
  const said = (why: WorldIdWhy, shape: WorldIdShape = {}) => {
    console.log(worldIdLogLine("signin", why, shape));
    return why === "ok";
  };
  if (!taken?.wid_nonce) return said("no_nonce");
  const used = await c.env.DB.prepare("UPDATE login_pending SET wid_nonce = NULL WHERE id = ? AND wid_nonce = ?").bind(p.id, taken.wid_nonce).run();
  if (!used.meta.changes) return said("nonce_taken");
  if (!taken.kept) return said("not_on");
  if (!(await keyCount(c, p.account_id))) return said("no_key");
  const j = await judgeWorldId(cfg, result, taken.wid_nonce, p.id);
  if (!j.proof) return said(j.why, j.shape);
  return said(j.proof.nullifier === taken.kept ? "ok" : "nullifier_mismatch", { ...j.shape, kind: j.proof.kind });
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
