// ---------- FIDO2 Server conformance API (#5715, 申請:fidocert) ----------
// The FIDO Alliance's conformance test tool drives a relying party through four fixed calls (FIDO2 Server
// Requirements and Transport Binding Profile, "Transport Binding Profile"):
//   POST <base>/attestation/options · /attestation/result · /assertion/options · /assertion/result
// They are opened ONLY on a server whose FIDO_CONFORMANCE is "1" (a test environment). Everywhere else every
// path under the base answers 404, as an unknown path does.
//
// This is a separate relying party for the tool: its own users, credentials and challenges (tables fido_conf_*,
// created on first use, only on the test server's database). It never touches account, passkey, seckey or a
// session, and the vault's own registration (attestationType "none", src/routes/passkeys.ts and seckeys.ts) is
// not changed. Here, unlike there, every attestation statement is checked (packed, tpm, android-key,
// android-safetynet, fido-u2f, apple, none) with @simplewebauthn/server, and authenticators are looked up in the
// FIDO Metadata Service (the BLOB's signature and certificate chain checked by MetadataService).
//
// Settings (wrangler vars / secrets of the TEST server only):
//   FIDO_CONFORMANCE        "1" opens the four calls
//   FIDO_CONFORMANCE_MDS    MDS BLOB URLs, comma-separated (the tool lists its test MDS servers)
//   FIDO_CONFORMANCE_MDS_ROOT  PEM of the root that signs those BLOBs (the tool's MDS root). Unset: FIDO's own root
//   FIDO_CONFORMANCE_ROOTS  JSON {format: [PEM, ...]}: the tool's attestation roots added to the library's (apple ...)

import { type Hono } from "hono";
import { MetadataService, SettingsService, generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { fromB64url, toB64url } from "@cap/core/encoding";
import type { App, C } from "../http.ts";
import type { Env } from "../config.ts";

/** Where the tool is pointed: https://<test host>/fido2 */
export const CONFORMANCE_BASE = "/fido2";
const CHALLENGE_MS = 5 * 60 * 1000;
const TIMEOUT_MS = 180_000;
const MAX_BODY = 64 * 1024;
/**
 * Every COSE algorithm the requirements list and the library verifies (ES256, EdDSA, ES384, ES512, PS256-512,
 * RS256-512, RS1 for older TPMs). Offered in this order in attestation/options.
 */
export const CONFORMANCE_ALGS = [-7, -8, -35, -36, -37, -38, -39, -257, -258, -259, -65535];
/** Formats that carry no authenticator model to look up: "none" proves nothing; fido-u2f has a zero AAGUID. */
const NO_METADATA_FORMATS = new Set(["none", "fido-u2f"]);
const ZERO_AAGUID = "00000000-0000-0000-0000-000000000000";

export const conformanceOn = (env: Env) => env.FIDO_CONFORMANCE === "1";

type Json = Record<string, unknown>;
const ok = (c: C, body: Json = {}) => c.json({ status: "ok", errorMessage: "", ...body }, 200);
const failed = (c: C, why: string) => c.json({ status: "failed", errorMessage: why }, 400);
const str = (v: unknown, max = 256): v is string => typeof v === "string" && v.length > 0 && v.length <= max;
const UV = new Set(["required", "preferred", "discouraged"]);

// ---------- storage (the test server's D1 only) ----------

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS fido_conf_user (username TEXT PRIMARY KEY, user_id TEXT NOT NULL, display_name TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS fido_conf_credential (id TEXT PRIMARY KEY, username TEXT NOT NULL, public_key TEXT NOT NULL, counter INTEGER NOT NULL, transports TEXT NOT NULL, fmt TEXT NOT NULL, aaguid TEXT NOT NULL, created_at INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS fido_conf_credential_user ON fido_conf_credential(username)",
  "CREATE TABLE IF NOT EXISTS fido_conf_challenge (challenge TEXT PRIMARY KEY, kind TEXT NOT NULL, username TEXT, uv TEXT NOT NULL, expires_at INTEGER NOT NULL)",
];
const schemaReady = new WeakMap<D1Database, Promise<unknown>>();
function ensureSchema(db: D1Database) {
  let p = schemaReady.get(db);
  if (!p) {
    p = db.batch(SCHEMA.map((q) => db.prepare(q))).catch((e) => {
      schemaReady.delete(db);
      throw e;
    });
    schemaReady.set(db, p);
  }
  return p;
}

async function saveChallenge(db: D1Database, challenge: string, kind: "att" | "ass", username: string | null, uv: string) {
  const now = Date.now();
  await db.batch([
    db.prepare("DELETE FROM fido_conf_challenge WHERE expires_at < ?").bind(now),
    db.prepare("INSERT INTO fido_conf_challenge (challenge, kind, username, uv, expires_at) VALUES (?, ?, ?, ?, ?)").bind(challenge, kind, username, uv, now + CHALLENGE_MS),
  ]);
}

/** The challenge the client signed (clientDataJSON.challenge), one-time: deleted as it is read. */
async function takeChallenge(db: D1Database, clientDataJSON: unknown, kind: "att" | "ass") {
  if (!str(clientDataJSON, 16 * 1024)) return null;
  let challenge: unknown;
  try {
    challenge = (JSON.parse(new TextDecoder().decode(fromB64url(clientDataJSON))) as Json).challenge;
  } catch {
    return null;
  }
  if (!str(challenge, 512)) return null;
  const row = await db
    .prepare("DELETE FROM fido_conf_challenge WHERE challenge = ? AND kind = ? RETURNING challenge, username, uv, expires_at")
    .bind(challenge, kind)
    .first<{ challenge: string; username: string | null; uv: string; expires_at: number }>();
  return row && row.expires_at >= Date.now() ? row : null;
}

// ---------- the Metadata Service (once per isolate, again after a failure) ----------

let mdsReady: { key: string; done: Promise<void> } | null = null;
/** Formats whose chains the library checks against its own roots (not the metadata's): the tool's roots are added. */
const ROOT_FORMATS = ["packed", "tpm", "android-key", "android-safetynet", "fido-u2f", "apple"] as const;
const defaultRoots = new Map<string, string[]>();
/**
 * Loads the MDS BLOBs the settings name. MetadataService checks each BLOB's certificate chain (to the MDS root) and
 * its signature, and keeps nothing from a BLOB that fails: its authenticators are then unknown (refused below).
 * FIDO_CONFORMANCE_ROOTS (JSON, e.g. {"apple":["-----BEGIN CERTIFICATE-----..."]}) adds the tool's attestation
 * roots for a format whose chain the library checks against its own roots.
 */
export function loadMetadata(env: Env): Promise<void> {
  const urls = (env.FIDO_CONFORMANCE_MDS ?? "").split(",").map((u) => u.trim()).filter(Boolean);
  const root = (env.FIDO_CONFORMANCE_MDS_ROOT ?? "").trim();
  const extra = (env.FIDO_CONFORMANCE_ROOTS ?? "").trim();
  const key = JSON.stringify([urls, root, extra]);
  if (mdsReady?.key === key) return mdsReady.done;
  if (root) SettingsService.setRootCertificates({ identifier: "mds", certificates: [root] });
  let roots: Record<string, unknown> = {};
  try {
    roots = extra ? (JSON.parse(extra) as Record<string, unknown>) : {};
  } catch {
    return Promise.reject(new Error("FIDO_CONFORMANCE_ROOTS is not JSON"));
  }
  for (const f of ROOT_FORMATS) {
    if (!defaultRoots.has(f)) defaultRoots.set(f, SettingsService.getRootCertificates({ identifier: f }));
    const more = Array.isArray(roots[f]) ? (roots[f] as unknown[]).filter((x): x is string => typeof x === "string") : [];
    SettingsService.setRootCertificates({ identifier: f, certificates: [...defaultRoots.get(f)!, ...more] });
  }
  // "permissive": the library alone does not refuse an unknown AAGUID (a "none" registration elsewhere in this
  // isolate keeps working); attestation/result refuses it itself (metadataFor below). No URL: FIDO's own MDS.
  const done = MetadataService.initialize({ mdsServers: urls.length ? urls : undefined, verificationMode: "permissive" }).catch((e) => {
    mdsReady = null;
    throw e;
  });
  mdsReady = { key, done };
  return done;
}

/** An attested authenticator must be in the metadata (and not reported compromised: getStatement throws then). */
async function metadataFor(fmt: string, aaguid: string): Promise<string | null> {
  if (NO_METADATA_FORMATS.has(fmt)) return null;
  if (aaguid === ZERO_AAGUID) return `attestation "${fmt}" without an AAGUID`;
  const statement = await MetadataService.getStatement(aaguid);
  return statement ? null : `no metadata statement for AAGUID ${aaguid}`;
}

// ---------- the four calls ----------

async function body(c: C): Promise<Json | null> {
  const raw = await c.req.text();
  if (raw.length > MAX_BODY) return null;
  try {
    const j = JSON.parse(raw) as unknown;
    return j && typeof j === "object" && !Array.isArray(j) ? (j as Json) : null;
  } catch {
    return null;
  }
}

/** The relying party is the test server itself: its origin, its host name. */
function rp(c: C) {
  const origin = new URL(c.env.PUBLIC_ORIGIN || c.req.url).origin;
  return { origin, rpID: new URL(origin).hostname, name: c.env.APP_NAME || "CAP SECURITY" };
}

/** The credential the tool sent, in the form the library reads (the tool says getClientExtensionResults). */
function credentialOf(b: Json) {
  const response = b.response as Json | undefined;
  if (!str(b.id, 1024) || b.type !== "public-key" || !response || typeof response !== "object") return null;
  const ext = (b.clientExtensionResults ?? b.getClientExtensionResults ?? {}) as Json;
  return { ...b, id: b.id, rawId: str(b.rawId, 1024) ? b.rawId : b.id, response, clientExtensionResults: ext && typeof ext === "object" ? ext : {} };
}

export function conformanceRoutes(app: Hono<App>) {
  app.all(`${CONFORMANCE_BASE}/*`, async (c, next) => {
    if (!conformanceOn(c.env)) return c.json({ error: "not found" }, 404);
    if (c.req.method !== "POST") return c.json({ error: "not found" }, 404);
    await ensureSchema(c.env.DB);
    await next();
  });

  app.post(`${CONFORMANCE_BASE}/attestation/options`, async (c) => {
    const b = await body(c);
    if (!b) return failed(c, "bad request");
    const username = b.username;
    const displayName = b.displayName ?? username;
    if (!str(username) || !str(displayName)) return failed(c, "username and displayName are required");
    const sel = (b.authenticatorSelection ?? {}) as Json;
    const uv = UV.has(sel.userVerification as string) ? (sel.userVerification as string) : "preferred";
    const attestation = ["none", "indirect", "direct", "enterprise"].includes(b.attestation as string) ? (b.attestation as string) : "none";
    const db = c.env.DB;
    let user = await db.prepare("SELECT user_id FROM fido_conf_user WHERE username = ?").bind(username).first<{ user_id: string }>();
    if (!user) {
      const id = new Uint8Array(32);
      crypto.getRandomValues(id);
      user = { user_id: toB64url(id) };
      await db.prepare("INSERT INTO fido_conf_user (username, user_id, display_name) VALUES (?, ?, ?)").bind(username, user.user_id, displayName).run();
    }
    const { results: creds } = await db.prepare("SELECT id, transports FROM fido_conf_credential WHERE username = ?").bind(username).all<{ id: string; transports: string }>();
    const residentKey = sel.residentKey === "required" || sel.requireResidentKey === true ? "required" : sel.residentKey === "preferred" ? "preferred" : "discouraged";
    const options = await generateRegistrationOptions({
      rpName: rp(c).name,
      rpID: rp(c).rpID,
      userName: username,
      userID: fromB64url(user.user_id),
      userDisplayName: displayName,
      timeout: TIMEOUT_MS,
      // "indirect" asks the client to choose; the library takes direct/enterprise/none
      attestationType: attestation === "indirect" ? "direct" : (attestation as "none" | "direct" | "enterprise"),
      excludeCredentials: creds.map((x) => ({ id: x.id, transports: JSON.parse(x.transports) as string[] })),
      authenticatorSelection: {
        residentKey,
        requireResidentKey: residentKey === "required",
        userVerification: uv as "required" | "preferred" | "discouraged",
        ...(sel.authenticatorAttachment === "platform" || sel.authenticatorAttachment === "cross-platform" ? { authenticatorAttachment: sel.authenticatorAttachment } : {}),
      },
      extensions: (b.extensions && typeof b.extensions === "object" ? b.extensions : undefined) as never,
      supportedAlgorithmIDs: CONFORMANCE_ALGS,
    });
    await saveChallenge(db, options.challenge, "att", username, uv);
    return ok(c, { ...options, attestation, excludeCredentials: options.excludeCredentials ?? [] } as unknown as Json);
  });

  app.post(`${CONFORMANCE_BASE}/attestation/result`, async (c) => {
    const b = await body(c);
    const cred = b && credentialOf(b);
    if (!cred) return failed(c, "bad request");
    const db = c.env.DB;
    const ch = await takeChallenge(db, (cred.response as Json).clientDataJSON, "att");
    if (!ch || !ch.username) return failed(c, "unknown or expired challenge");
    try {
      await loadMetadata(c.env);
    } catch (e) {
      console.error("fido conformance: metadata", String((e as Error).message).slice(0, 200));
      return failed(c, "metadata unavailable");
    }
    const { origin, rpID } = rp(c);
    let v: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
    try {
      v = await verifyRegistrationResponse({
        response: cred as never,
        expectedChallenge: ch.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        expectedType: "webauthn.create",
        requireUserPresence: true,
        requireUserVerification: ch.uv === "required",
        supportedAlgorithmIDs: CONFORMANCE_ALGS,
      });
    } catch (e) {
      return failed(c, String((e as Error).message).slice(0, 300));
    }
    if (!v.verified || !v.registrationInfo) return failed(c, "attestation not verified");
    const info = v.registrationInfo;
    let why: string | null;
    try {
      why = await metadataFor(info.fmt, info.aaguid);
    } catch (e) {
      why = String((e as Error).message).slice(0, 300); // a compromised authenticator
    }
    if (why) return failed(c, why);
    const id = info.credential.id;
    if (await db.prepare("SELECT 1 FROM fido_conf_credential WHERE id = ?").bind(id).first()) return failed(c, "credential already registered");
    await db
      .prepare("INSERT INTO fido_conf_credential (id, username, public_key, counter, transports, fmt, aaguid, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(id, ch.username, toB64url(info.credential.publicKey), info.credential.counter, JSON.stringify(info.credential.transports ?? []), info.fmt, info.aaguid, Date.now())
      .run();
    return ok(c);
  });

  app.post(`${CONFORMANCE_BASE}/assertion/options`, async (c) => {
    const b = await body(c);
    if (!b) return failed(c, "bad request");
    const db = c.env.DB;
    const uv = UV.has(b.userVerification as string) ? (b.userVerification as string) : "preferred";
    let username: string | null = null;
    let allow: { id: string; transports?: string[] }[] = [];
    if (b.username !== undefined && b.username !== "") {
      if (!str(b.username)) return failed(c, "bad username");
      username = b.username;
      const { results } = await db.prepare("SELECT id, transports FROM fido_conf_credential WHERE username = ?").bind(username).all<{ id: string; transports: string }>();
      if (!results.length) return failed(c, "user has no credentials");
      allow = results.map((x) => ({ id: x.id, transports: JSON.parse(x.transports) as string[] }));
    }
    const options = await generateAuthenticationOptions({
      rpID: rp(c).rpID,
      allowCredentials: allow,
      timeout: TIMEOUT_MS,
      userVerification: uv as "required" | "preferred" | "discouraged",
      extensions: (b.extensions && typeof b.extensions === "object" ? b.extensions : undefined) as never,
    });
    await saveChallenge(db, options.challenge, "ass", username, uv);
    return ok(c, { ...options, allowCredentials: options.allowCredentials ?? [] } as unknown as Json);
  });

  app.post(`${CONFORMANCE_BASE}/assertion/result`, async (c) => {
    const b = await body(c);
    const cred = b && credentialOf(b);
    if (!cred) return failed(c, "bad request");
    const db = c.env.DB;
    const ch = await takeChallenge(db, (cred.response as Json).clientDataJSON, "ass");
    if (!ch) return failed(c, "unknown or expired challenge");
    const row = await db
      .prepare("SELECT c.id, c.username, c.public_key, c.counter, c.transports, u.user_id FROM fido_conf_credential c JOIN fido_conf_user u ON u.username = c.username WHERE c.id = ?")
      .bind(cred.id)
      .first<{ id: string; username: string; public_key: string; counter: number; transports: string; user_id: string }>();
    if (!row) return failed(c, "unknown credential");
    // the credential must be one the options allowed (a username was given) and belong to the user it says
    if (ch.username && ch.username !== row.username) return failed(c, "credential not allowed");
    const userHandle = (cred.response as Json).userHandle;
    if (userHandle !== undefined && userHandle !== null && userHandle !== "" && userHandle !== row.user_id) return failed(c, "userHandle does not match");
    const { origin, rpID } = rp(c);
    let v: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      v = await verifyAuthenticationResponse({
        response: cred as never,
        expectedChallenge: ch.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        expectedType: "webauthn.get",
        credential: { id: row.id, publicKey: fromB64url(row.public_key), counter: row.counter, transports: JSON.parse(row.transports) as never },
        requireUserVerification: ch.uv === "required",
        advancedFIDOConfig: { userVerification: ch.uv as "required" | "preferred" | "discouraged" },
      });
    } catch (e) {
      return failed(c, String((e as Error).message).slice(0, 300));
    }
    if (!v.verified) return failed(c, "assertion not verified");
    // the signature counter only moves forward (the library refused a counter that did not grow)
    await db.prepare("UPDATE fido_conf_credential SET counter = ? WHERE id = ?").bind(v.authenticationInfo.newCounter, row.id).run();
    return ok(c);
  });
}
