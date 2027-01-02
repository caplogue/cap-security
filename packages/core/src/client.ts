// Thin HTTP client for apps/server. All crypto happens here, on the client side.
// Keys live only in this object's memory; nothing is written to disk.
import {
  LABEL,
  decryptItem,
  deriveAuthKey,
  deriveKek,
  deriveMasterKey,
  encryptItem,
  newSalt,
  newVaultKey,
  unwrap,
  unwrapVaultKey,
  unwrapVaultKeyWithPasskey,
  unwrapVaultKeyWithPinWrap,
  wrap,
  wrapVaultKey,
  wrapVaultKeyForPasskey,
  wrapVaultKeyForPinWrap,
} from "./crypto.ts";
import { type Bytes, fromB64url, newId, toB64url, trimTrailing } from "./encoding.ts";
import { newServiceAccount, parseServiceToken, serviceKeys } from "./service.ts";
import { applyDeviceKey, DeviceKeyRequired, type DeviceKeyStore, newDeviceKey, parseDeviceKey } from "./devicekey.ts";
import { deriveRecoveryAuthKey, newRecoveryCode, unwrapVaultKeyWithRecovery, wrapVaultKeyForRecovery } from "./generate.ts";
import { DEFAULT_KDF, type KdfParams, assertKdfUpgradeOnly, isKdfAcceptable, isKdfParams } from "./params.ts";
import { aliasCommitment, generateAliasLocal, newAliasNonce } from "./alias.ts";
import { type SenderStat, siteOf } from "./leak.ts";
import type { ExportItem } from "./export.ts";
import { type PasskeySites, normalizePasskeySites } from "./passkeysites.ts";
import { type MemberCheck, type PinHow, ROSTER_ID, type VaultRoster, emptyRoster, memberCheck, parseRoster } from "./roster.ts";
import { type DuplicateMode, type ImportPlan, planImport } from "./importers.ts";
import { type AttachmentRef, decryptFile, encryptFile } from "./attach.ts";
import { makeProof, newSessionKey, newStorableSessionKey, PROOF_HEADER, type SessionJwk } from "./proof.ts";
import { type ManifestSeqStore, RollbackDetected, type RollbackReason, type VaultManifest, isManifest, itemsHash, memoryManifestSeqs, signManifest, verifyManifest } from "./manifest.ts";
import {
  contactCode,
  contactCodeV2,
  contactKeyMatches,
  generateAccountKeyPair,
  keyFingerprint,
  keyFingerprintV2,
  parseAnyContactCode,
  emergencyUpgradeTag,
  openEmergencyKeyAny,
  openVaultKeyAny,
  publicKeyOf,
  sealEmergencyKey,
  sealEmergencyKeyV2,
  sealVaultKey,
  sealVaultKeyV2,
  unwrapEmergencyPin,
  unwrapPrivateKey,
  unwrapPrivateKeyV2,
  verifyEmergencyUpgradeTag,
  wrapEmergencyPin,
  wrapPrivateKey,
  wrapPrivateKeyV2,
} from "./keys.ts";
import { XWING, xwingKeyPair, xwingPublicKey } from "./xwing.ts";
import {
  type ApprovalAnswer,
  type ApprovalKeys,
  type ApprovalRequest,
  approvalCode,
  checkFillAnswer,
  deviceFingerprint,
  fillAnswer,
  sealUnlockAnswer,
  verifyApprovalRequest,
} from "./approve.ts";

/** A computer's request as the phone lists it (#2697). */
export interface PendingApproval {
  id: string;
  created_at: number;
  expires_at: number;
  request: ApprovalRequest;
  /** the 6-digit code the computer shows too (approve.ts approvalCode) */
  code: string;
  /** a short name of the computer's identity key, for remembering it */
  device_id: string;
}

export class ApiError extends Error {
  readonly status: number;
  /** the JSON the server answered with, when it gave more than the error text */
  readonly body: Record<string, unknown>;
  constructor(status: number, message: string, body: Record<string, unknown> = {}) {
    super(`${status} ${message}`);
    this.status = status;
    this.body = body;
  }
}

/**
 * #1656: the account is in key-only mode. The master password opens nothing: unlock with a security key
 * (a passkey sign-in in the web vault or the app) or reset with the recovery code. An ApiError (403), so
 * code that checks the status keeps working; CLI, extension and MCP show this message and stop.
 */
export class KeyOnlyRequired extends ApiError {
  constructor(body: Record<string, unknown> = { key_only: true }) {
    super(403, "key only", body);
    this.message = "this account opens only with a security key: open it with your security key (or reset it with the recovery code)";
    this.name = "KeyOnlyRequired";
  }
}

/** The second steps a sign-in can be finished with: a security key, a code from an authenticator app, a backup code. */
export type SecondKind = "security_key" | "world_id" | "totp" | "backup";

/** What the page hands to IDKit.request (#568): the signed request context for World App, no secret in it. */
export interface WorldIdRequest {
  app_id: string;
  action: string;
  signal: string;
  environment: string;
  rp_context: { rp_id: string; nonce: string; created_at: number; expires_at: number; signature: string };
}

/** What POST /api/login answers: a session, or (with a security key or an authenticator app) the second step to finish. */
interface LoginAnswer {
  token?: string;
  account_id?: string;
  wrapped_vk?: string;
  /** 監査 T-59: the server bound the session to the key sent with the sign-in */
  bound?: boolean;
  server_time?: number;
  /** options: only when the account has a security key. kinds: absent from servers before v0.40 (= security key). */
  /** match: the number to pick on the approve page (audit T-29; absent from servers before it) */
  /** devices, device_challenge (#5584): the registered devices that may finish with their signature, and what they sign */
  second_factor?: {
    challenge_id: string; kinds?: SecondKind[]; options?: Record<string, unknown>; approve_url: string; match?: number; devices?: string[]; device_challenge?: string;
  };
  /** #5584: this sign-in registered the device (opts.device of login) under this id */
  device_id?: string;
  /** REQUIRE_SECOND_FACTOR (ASVS V6.3.3): the token is enroll-only; kinds = what may be set up */
  second_factor_setup?: { kinds: ("security_key" | "totp")[] };
}

/**
 * #5584: this device's own signing key for "master password + fingerprint, no security key". The Android app keeps
 * it in the phone's secure hardware, usable only after the fingerprint or the phone's PIN (apps/android
 * DeviceKeyBridge); the server keeps the public half (apps/server/src/logindevice.ts). All strings are base64url.
 */
export interface LoginDevice {
  /** what this device calls itself in the owner's list */
  name: string;
  /** the id the server gave this device's key for the account, or null when it has none */
  id(email: string): Promise<string | null>;
  /** signs the text with the key (ECDSA P-256 / SHA-256; DER or r‖s) */
  sign(email: string, message: string): Promise<string>;
  /** makes a new key for the account (replacing one it had) and returns the public half (SPKI) */
  make(email: string): Promise<string>;
  /** the server registered the key made last under this id */
  keep(email: string, id: string): Promise<void>;
}

/** What a device signs for the pending sign-in (the server builds the same text). */
export const loginDeviceMessage = (what: "sign-in" | "enroll", challengeId: string, challenge: string): string =>
  `cap-security device ${what} v1\n${challengeId}\n${challenge}`;

export interface LoginDeviceInfo {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

/**
 * Finishes the second step of a sign-in (a security key, an authenticator app
 * or a backup code). The web vault calls the key itself and passes the answer to
 * finish(), or a typed code to finishCode(); the CLI and the extension cannot
 * reach the key for this site, so they show approveUrl (the owner opens it and
 * touches the key or types a code there) and wait with poll().
 */
export type SecondFactorHandler = (step: {
  challengeId: string;
  kinds: SecondKind[];
  /** WebAuthn request options; empty when the account has no security key */
  options: Record<string, unknown>;
  approveUrl: string;
  /** the number the owner must pick on the approve page: show it next to approveUrl (null from older servers) */
  match: number | null;
  finish(credential: unknown): Promise<LoginAnswer>;
  finishCode(kind: "totp" | "backup", code: string): Promise<LoginAnswer>;
  /** World ID (kinds has "world_id"): the signed request for World App, then its result */
  worldIdRequest(): Promise<WorldIdRequest>;
  finishWorldId(result: unknown): Promise<LoginAnswer>;
  poll(signal?: AbortSignal): Promise<LoginAnswer>;
}) => Promise<LoginAnswer>;

/**
 * The master password was right, but the server asks every sign-in for a second step (REQUIRE_SECOND_FACTOR,
 * ASVS V6.3.3) and the account has none. The client now holds an enroll-only session: it can add a security key
 * (and, when `kinds` has "totp", set up the authenticator app) and nothing else. Sign in again after that.
 */
export class SecondFactorSetupRequired extends Error {
  readonly kinds: ("security_key" | "totp")[];
  constructor(kinds: ("security_key" | "totp")[]) {
    super("second factor setup required");
    this.kinds = kinds;
  }
}

/** The master password was right but the account asks for its security key and no handler was given. */
export class SecondFactorRequired extends Error {
  readonly approveUrl: string;
  /** the number to pick on the approve page */
  readonly match: number | null;
  constructor(approveUrl: string, match: number | null = null) {
    super("security key required");
    this.approveUrl = approveUrl;
    this.match = match;
  }
}

export interface SecurityKeyInfo {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

/** GET /api/second-factor: every second step of the account at a glance. */
export interface SecondFactorStatus {
  security_keys: number;
  totp: boolean;
  totp_at: number | null;
  /** unused backup codes */
  backup_codes: number;
  /** passkeys that unlock the vault (#5699; older servers leave it out) */
  passkeys?: number;
}

export interface ItemBody {
  title: string;
  /** item kind (v0.16, kinds.ts); absent = login */
  kind?: "login" | "card" | "address" | "note" | "ssh" | "env";
  username?: string;
  password?: string;
  /** 監査 T-35 (browser extension): "domain" = fill on every host of the URL's registrable domain; absent = the exact host only */
  match?: "domain";
  url?: string;
  notes?: string;
  ai?: "never";
  /** per-site email alias address bound to this item (v0.3) */
  alias?: string;
  /** nonce of the alias commitment; needed to rebuild it, never sent in clear */
  alias_nonce?: string;
  /** files attached to this item (v0.13): name, type and per-file key, encrypted with the rest of the body */
  attachments?: AttachmentRef[];
  /** earlier passwords of a login, newest first (v0.30, pwhistory.ts) */
  password_history?: { password: string; changed_at: number }[];
  /** v0.31: starred items come first in the list */
  favorite?: boolean;
  /** v0.32: the folder the item is filed in (folders.ts) */
  folder?: string;
  [k: string]: unknown;
}

export interface VaultItem<T = ItemBody> {
  /** the vault the item belongs to; the personal vault's id is the account id */
  vault_id: string;
  id: string;
  revision: number;
  deleted: boolean;
  updated_at: number;
  body: T | null;
  /**
   * v0.29: the item is in the trash. Such a row also has deleted: true (so every
   * list that skips deleted rows skips it) but keeps its body, for restoring.
   */
  trashed?: boolean;
  /** when it went to the trash (with trashed) */
  trashed_at?: number;
}

export type VaultRole = "owner" | "write" | "read";

export interface VaultInfo {
  id: string;
  /** "emergency": another account's personal vault, opened through emergency access */
  kind: "personal" | "shared" | "emergency";
  role: VaultRole;
}

/** #3101: a vault the company lends (label: plain text the operator can read). */
export interface Lendable {
  vault_id: string;
  label: string;
  max_minutes: number;
}

/** #3101: one request and what became of it (the owner's view adds borrower_id, borrower_email, decided_by, rotated_at, pw_changed_at). */
export interface Loan {
  id: string;
  vault_id: string;
  label?: string | null;
  reason: string;
  minutes: number;
  state: "requested" | "active" | "returned" | "expired" | "denied" | "cancelled";
  requested_at: number;
  decided_at: number | null;
  expires_at: number | null;
  ended_at: number | null;
  borrower_id?: string;
  borrower_email?: string;
  decided_by?: string | null;
  rotated_at?: number | null;
  pw_changed_at?: number | null;
}

export type EmergencyAccessKind = "view" | "takeover";
export type EmergencyState = "idle" | "requested" | "granted";

export interface EmergencyContact {
  id: string;
  /** the other account: the grantee in `trusted`, the grantor in `trustedBy` */
  account_id: string;
  email: string;
  access: EmergencyAccessKind;
  wait_days: number;
  state: EmergencyState;
  requested_at: number | null;
  /** server time at which a pending request opens by itself */
  opens_at: number | null;
  created_at: number;
  /** audit T-11: the grantor recovered the account since (new VK); the contact must be named again */
  stale?: true;
  /** #1762: which key the VK is sealed with now (1 = X25519, 2 = X-Wing) */
  seal?: 1 | 2;
  /** #1811 (trusted only): the contact offered its post-quantum key; resealEmergencyContacts checks it */
  upgrade_offered?: true;
}

/** #1762: what resealEmergencyContacts did with each trusted contact that offered its post-quantum key. */
export interface EmergencyResealResult {
  /** re-sealed to the contact's X-Wing key */
  resealed: string[];
  /** the upgrade tag did not verify against the pinned key: nothing was sealed (the server, or someone else, made it) */
  refused: string[];
  /** named before the pin existed: ask the contact for a new code instead */
  needCode: string[];
}

/** A member of a shared vault, as the server lists it, with the fingerprint computed here. */
export interface VaultMember {
  account_id: string;
  email: string;
  role: VaultRole;
  /** base64url X25519 public key */
  public_key: string;
  /** base64url X-Wing public key, once the member's app made one (#1759); null before */
  public_key_v2: string | null;
  /**
   * compare it with the member out of band: keyFingerprintV2(public_key_v2) when the server lists a v2
   * key (what the member's own Sharing screen shows, #1763), keyFingerprint(public_key) otherwise
   */
  fingerprint: string;
  /** which key `fingerprint` covers */
  fingerprint_version: 1 | 2;
  created_at: number;
  /**
   * 監査 T-60: the listed key against the vault's roster (roster.ts). "checked": it is the key an owner
   * checked; "changed": it differs from that key (the server or the member's account changed it since);
   * "unchecked": nobody pinned a key for this member yet; "self": this account, with its own key.
   */
  check: MemberCheck;
  /** who checked the pinned key (account id), when a pin exists */
  checked_by: string | null;
  /** when it was checked (seconds), when a pin exists */
  checked_at: number | null;
}

/** 監査 T-60: a remaining member's key, as the server lists it, differs from the key pinned in the roster. Nothing was sent. */
export class MemberKeyChanged extends Error {
  readonly members: { accountId: string; email: string }[];
  constructor(members: { accountId: string; email: string }[]) {
    super(`${members.map((m) => m.email || m.accountId).join(", ")}: key changed on the server since it was checked — compare fingerprints again before continuing`);
    this.members = members;
  }
}

/** 監査 T-60: remaining members whose key nobody checked yet. Nothing was sent; pass allowUnchecked after an explicit confirmation. */
export class UncheckedMembers extends Error {
  readonly members: { accountId: string; email: string }[];
  constructor(members: { accountId: string; email: string }[]) {
    super(`${members.map((m) => m.email || m.accountId).join(", ")}: key not checked yet — check it before removing someone, or confirm to continue without`);
    this.members = members;
  }
}

/**
 * The member was added (the vault key is sealed to them), but the key that was checked could not be
 * written to the vault's roster. Confirm the member's fingerprint again in the member list to retry.
 */
export class PinNotSaved extends Error {
  readonly accountId: string;
  constructor(accountId: string, cause: unknown) {
    super("the member was added, but the checked key could not be recorded: confirm their fingerprint again in the member list", { cause });
    this.accountId = accountId;
  }
}

/** The account a contact code names, checked with the server, before anything is sealed to it. */
export interface ContactPreview {
  accountId: string;
  email: string;
  /** base64url X25519 key: from the code (v1), or as the server lists it (v2; never sealed to when a v2 key is known) */
  publicKey: string;
  /** base64url X-Wing key, checked against the hash in a v2 code; null for a v1 code */
  publicKeyV2: string | null;
  /** fingerprint v2 of publicKeyV2 for a v2 code, v1 of publicKey for a v1 code */
  fingerprint: string;
  /** 1: an old contact code ("this contact uses an old key — ask them to update the app"), 2: post-quantum */
  version: 1 | 2;
}

/**
 * #1763 (PQ_SHARING.md §2.3, scene A): the server answered a v2 contact code with a key whose hash is
 * not the one in the code. Nothing was sealed.
 */
/**
 * #1765 (PQ_SHARING.md §3.5 phase 3): this vault takes only post-quantum (X-Wing) seals, and these people
 * have only an old key (a v1 contact code, or no v2 key pinned). Nothing was sent: ask them to update the app.
 */
export class OldKeyMembers extends Error {
  readonly members: { accountId: string; email: string }[];
  constructor(members: { accountId: string; email: string }[]) {
    super(`${members.map((m) => m.email || m.accountId).join(", ")}: this vault takes only new keys — ask them to update the app, then try again`);
    this.members = members;
  }
}

export class ContactKeyMismatch extends Error {
  constructor() {
    super("the server answered with a key that does not match this contact code: nothing was sent");
  }
}

/** Sync position per vault id. */
export type SyncCursors = Record<string, number>;

/** `seal2`: this account's own seal of the vault key is v2 (X-Wing; #1811) */
/**
 * #1765: v1 seals stop in a vault once it has this many people, all on v2 (the server's migration 0059 / V1_OFF_SQL
 * use the same number). 仮決め (?pending): 2 — a vault with only its owner still takes a member on an older app.
 */
export const V1_OFF_MIN_PEOPLE = 2;

/** A member that is a service account (the server lists its name). Since #1818 it may hold an X-Wing key like a person. */
const isServiceMember = (m: VaultMember): boolean => !!(m as VaultMember & { service_name?: string | null }).service_name;

type VaultEntry = VaultInfo & { key: Bytes; keyGen?: number; seal2?: boolean; v1Off?: boolean; rotateDue?: boolean };

/** A vault's live rows (id → revision) as of seq `cursor`. */
type Head = { cursor: number; revs: Map<string, number> };

/** An unlocked session written out by CapClient.exportSession() (key bytes as base64url). */
export interface KeptSession {
  v: 1;
  origin: string;
  token: string;
  accountId: string;
  ak: string | null;
  vk: string;
  kdf: KdfParams;
  sk: string | null;
  /** #1761: the X-Wing seed (audit T-60); absent from sessions kept before it or against an older server */
  sk2?: string | null;
  vaults: (VaultInfo & { key: string; keyGen?: number })[];
  dk: string | null;
  /** 監査 T-59: the session is bound to a device key; restoreSession needs that key (kept by the app, not here). */
  bound?: boolean;
}

/** 409 bodies that mean "reload the vault key and try again". */
/** What POST /api/recovery/start hands back (audit T-11: enough to make a new VK). */
interface RecoveryStart {
  account_id: string;
  /** ASVS V6.4.3: set when the account has a second step; /stage and /reset ask for it */
  grant?: string | null;
  recovery_wrapped_vk: string;
  kdf: KdfParams;
  key_gen?: number;
  wrapped_private_key?: string | null;
  /** #1761: the X-Wing seed wrapped by the old VK (absent from a server before #1759) */
  wrapped_private_key_v2?: string | null;
  seq?: number;
  items?: { id: string; revision: number; wrapped_ik: string }[];
}

/**
 * ASVS V6.4.3: an account with an authenticator app or a security key needs one of these with the
 * recovery code. `hold` = "I have neither": the server mails the account's address and lets the
 * recovery code work alone after 72 hours. Without any of them the server answers 403 with
 * `{ totp, backup, hold_ready_at }` (an ApiError's body).
 */
export interface RecoverySecond {
  totp?: string;
  backupCode?: string;
  hold?: boolean;
}

/** #5864: what the server asks for before the recovery code is made again while signed in. */
export interface RecoveryCodeOptions {
  /** the account has a second step: one of `kinds` must answer */
  second: boolean;
  kinds: SecondKind[];
  /** with "security_key" in kinds: the request for navigator.credentials.get, and its id */
  challengeId?: string;
  options?: Record<string, unknown>;
}

/** #5864: the answer to the second step when the recovery code is made again (one of them). */
export interface RecoveryCodeSecond {
  challengeId?: string;
  credential?: unknown;
  totp?: string;
  backupCode?: string;
}

/** Re-wrapped item keys one recovery request carries (the server takes up to 5,000 a request). */
export const RECOVERY_CHUNK = 4000;

/**
 * Re-wraps each item key from the old VK to the new one. An IK the old VK cannot open was
 * unreadable before too: it is sent back as it is, so it cannot block the recovery.
 */
async function rewrapItemKeys(oldVk: Bytes, vk: Bytes, items: { id: string; revision: number; wrapped_ik: string }[]) {
  const out: { id: string; revision: number; wrapped_ik: string }[] = [];
  for (const it of items) {
    let ik: Bytes;
    try {
      ik = await unwrap(oldVk, it.wrapped_ik, LABEL.ikAad(it.id));
    } catch {
      out.push({ id: it.id, revision: it.revision, wrapped_ik: it.wrapped_ik });
      continue;
    }
    out.push({ id: it.id, revision: it.revision, wrapped_ik: await wrap(vk, ik, LABEL.ikAad(it.id)) });
    ik.fill(0);
  }
  return out;
}

/** #2321: an import sends new items this many at a time, and at most this much ciphertext per request (the server's limits, apps/server/src/routes/items.ts). */
export const IMPORT_BATCH_MAX = 100;
/** The first batch of an import: small, so the page can estimate the time left within seconds. */
export const IMPORT_FIRST_BATCH = 3;
const IMPORT_BATCH_BYTES = 1400 * 1024;
const isKeyChanged = (e: unknown) => e instanceof ApiError && e.status === 409 && /vault (key )?changed/.test(e.message);

interface Keys {
  accountId: string;
  /** null after a passkey unlock: the master password was not entered. */
  ak: Bytes | null;
  /** the personal vault's key */
  vk: Bytes;
  kdf: KdfParams;
  /** X25519 private key (PKCS#8); null only against a server without vaults */
  sk: Bytes | null;
  /**
   * #1761 (audit T-60, PQ_SHARING.md §2.1): the 32-byte X-Wing seed, made on the device at the
   * first unlock against a server that stores v2 keys. null/absent for a service account, an
   * older server or an older offline copy.
   */
  seed2?: Bytes | null;
  /** every vault this account can open, with its key (personal → vk) and key generation */
  vaults: Map<string, VaultEntry>;
}

/** A v3 onion service name (56 base32 letters + ".onion"), or a name under one (vault.<onion>: Tor reaches
 * the same service, which reads the Host to route it). */
const ONION_HOST = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z2-7]{56}\.onion$/i;

/** Whether the URL names a Tor onion service (reach it only through Tor). */
export function isOnionUrl(url: string): boolean {
  try {
    return ONION_HOST.test(new URL(url).hostname);
  } catch {
    return false;
  }
}

/**
 * The server URL must be https, except on this machine (localhost, 127.0.0.0/8,
 * ::1) for development, and a v3 .onion (v0.40): Tor encrypts the whole way to
 * the onion service and its name is its key. Elsewhere, over plain http the AK
 * and the session token would travel in clear. Returns the URL without a trailing slash.
 */
export function checkServerUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`invalid server URL: ${url}`);
  }
  const loopback = u.hostname === "localhost" || u.hostname === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(u.hostname);
  const onion = ONION_HOST.test(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && (loopback || onion))) {
    throw new Error(`refusing insecure server URL ${u.origin}: use https:// (http is allowed only for localhost and a .onion)`);
  }
  return trimTrailing(url, "/");
}

/** One item row as the server stores it (ciphertext only). */
export interface OfflineRow {
  id: string;
  revision: number;
  wrapped_ik: string;
  body: string;
  updated_at: number;
}

/**
 * A change made while the offline copy was open (v0.23). Only ciphertext: the
 * item is encrypted on this device with its vault key, bound to `rev`. It is
 * sent with the ordinary putItem/deleteItem the next time the vault is
 * unlocked online (CapClient.sendPending).
 */
export interface PendingChange {
  op: "put" | "delete";
  vault_id: string;
  id: string;
  /** the revision the server had when this device changed the item (0: a new item) */
  base: number;
  /** put: the revision the ciphertext is bound to (the one shown offline) */
  rev?: number;
  wrapped_ik?: string;
  body?: string;
  at: number;
}

/** What sendPending did: sent, kept both (the server's version changed meanwhile), or could not send. */
export interface PendingResult {
  sent: number;
  /** puts that met a newer version on the server: saved as a new item next to it */
  copies: { vault_id: string; id: string; title: string }[];
  /** deletes that met a newer version on the server: the server's version is kept */
  kept: { vault_id: string; id: string }[];
  /** changes to vaults this account can no longer write to: dropped */
  dropped: number;
  /** changes still waiting (the connection failed part way) */
  left: number;
}

/**
 * The offline copy of a vault (v0.17): exactly what the server holds for the
 * account — KDF salt and parameters, the password-wrapped VK, the wrapped
 * X25519 private key, the sealed shared vault keys and the encrypted item
 * rows. No key, password, token or decrypted field is in it. Opened only with
 * the master password (CapClient.unlockOffline), read-only.
 */
export interface OfflineSnapshot {
  v: 1;
  origin: string;
  email: string;
  account_id: string;
  saved_at: number;
  salt: string;
  kdf: KdfParams;
  /** the account used a device key when the copy was taken (v0.22) */
  device_key?: boolean;
  wrapped_vk: string;
  public_key: string | null;
  wrapped_private_key: string | null;
  /** #1761: the X-Wing public key and the seed wrapped by the VK (absent in copies made before) */
  public_key_v2?: string | null;
  wrapped_private_key_v2?: string | null;
  /** the personal vault's key generation (audit T-11: raised by a recovery); absent = 0 */
  key_gen?: number;
  /** shared vaults this account had open, with their sealed keys (and its role, v0.23) */
  vaults: { id: string; key_gen?: number; role?: VaultRole; wrapped_vault_key: string }[];
  /** live rows per vault id (the personal vault is the account id) */
  rows: Record<string, OfflineRow[]>;
  cursors: SyncCursors;
  /** changes made offline and not sent yet (v0.23) */
  pending?: PendingChange[];
  /**
   * 監査 T-10: per vault, the last manifest this device verified and the live (id, revision)
   * list it saw at `cursors[vault]`. unlockOffline checks them again (OfflineManifest).
   */
  manifests?: Record<string, OfflineManifest>;
}

/** A vault's manifest as kept in an offline copy, with the live rows it was checked against. */
export interface OfflineManifest {
  manifest: VaultManifest;
  /** [id, revision] of every live row (trash included) at the copy's cursor */
  live: [string, number][];
}

const OFFLINE_READ_ONLY = "offline copy: this needs a connection";

export interface SessionInfo {
  id: string;
  created_at: number;
  last_seen_at: number;
  ip: string | null;
  ua: string | null;
  current: boolean;
}

export type SupportTicket = { id: string; subject: string; status: "open" | "answered" | "closed"; created_at: number; updated_at: number };
export type SupportMessage = { id: string; author: "user" | "staff"; body: string; created_at: number };

/** The header that carries the auth key when the server asks for the master password again (server: src/http.ts stepUp). */
export const REAUTH_HEADER = "x-cap-reauth";

/** What a device knew of a vault before a read went out (#2030): heads' cursor (-1 = nothing yet) and the highest signed seq seen. */
type ManifestBase = { cursor: number; seen: number };

/** Byte-for-byte equality (both are this device's own keys; not compared against anything an attacker picks). */
const sameBytes = (a: Bytes, b: Bytes): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** #3354: the steps onStage is told about (設計 D8). render is the app's own (after sync). */
export type StageName = "prelogin" | "kdf" | "login" | "second_wait" | "second" | "account" | "renew" | "vaults" | "rotate" | "sync" | "decrypt" | "render";
/**
 * #3354: what a step may carry besides its time: counts and the Worker's placement only (設計 D8: never an email, an id,
 * a URL, an item's name or an IP). items is a power of ten (0, 1, 10, 100, 1000…), not the exact count.
 */
export type StageExtra = { rt?: number; vaults?: number; items?: number; kdf_m?: number; kdf_t?: number; kdf_p?: number; failed?: number; place?: string };
const STAGE_EXTRA_KEYS = ["rt", "vaults", "items", "kdf_m", "kdf_t", "kdf_p", "failed", "place"] as const;
/** 0 → 0, 1–9 → 1, 10–99 → 10, 100–999 → 100 … */
/** #3652: how many vaults a sync reads at the same time */
export const SYNC_POOL = 4;
/** Runs fn over xs with at most n at a time; the answers come back in the order of xs (the first failure is thrown). */
export async function inPool<X, Y>(xs: X[], n: number, fn: (x: X) => Promise<Y>): Promise<Y[]> {
  const out = new Array<Y>(xs.length);
  let next = 0;
  const lane = async () => {
    while (next < xs.length) {
      const i = next++;
      out[i] = await fn(xs[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(n, xs.length)) }, lane));
  return out;
}

function magnitude(n: number): number {
  return n <= 0 ? 0 : 10 ** Math.floor(Math.log10(n));
}

export class CapClient {
  readonly baseUrl: string;
  token: string | null;
  private keys: Keys | null = null;
  /** Ciphertext rows seen by sync() since the last unlock, per vault (for offlineSnapshot). */
  private rows = new Map<string, Map<string, OfflineRow>>();
  /** Vaults whose rows were synced from the start (cursor 0) since the last unlock. */
  private rowsComplete = new Map<string, number>();
  /** Set while an offline copy is open (unlockOffline): no network at all. */
  private offline: OfflineSnapshot | null = null;
  /** The re-entered master password's auth key, per passkey registration challenge (until addPasskey). */
  private passkeyAk = new Map<string, Uint8Array>();
  /** #3506: the wrap made for this device at the last unlock (for "PIN not required"), until takePinWrap. */
  private madePinWrap: PinWrap | null = null;
  /** Changes made offline and not sent yet (v0.23): kept in the offline copy. */
  private pending: PendingChange[] = [];
  /** Where this app keeps device keys (v0.22). null: device keys cannot be used here. */
  deviceKeys: DeviceKeyStore | null = null;
  /**
   * ASVS V8.2.4 (#1483): asked when the server wants the master password again before a sensitive call (the request
   * came from another country or browser than the sign-in). Returns the email and password, or null to give up
   * (the call then fails with the 403 "reauth required"). Unset: the 403 goes to the caller as it is.
   */
  reauthPrompt: (() => Promise<{ email: string; password: string } | null>) | null = null;
  /** The device key the vault was last unlocked with by password (kept to re-wrap on a password change). */
  private dkInUse: string | null = null;
  /** signed in with a service account token */
  private service = false;
  /**
   * Highest vault-manifest seq this device has verified, per vault (監査 T-10). In memory by
   * default; an app that keeps it on disk also catches a rollback across restarts.
   */
  manifestSeqs: ManifestSeqStore = memoryManifestSeqs();
  /** Live rows (id → revision) of each vault as of `cursor`, to check and sign its manifest (監査 T-10). */
  private heads = new Map<string, Head>();
  /**
   * #3353 (点検書 P5・設計 D5): what the last sign-in's answer carried (`first`), each part used once by the read
   * right after it instead of its own round trip: the vault list by the unlock, the first page of each vault by
   * the first sync from cursor 0, the account's status by accountStatus(). Kept FIRST_TTL_MS, dropped by lock().
   * The parts go through the same checks as a fetched answer (public keys, manifest, rollback).
   */
  private first: { at: number; vaults?: VaultsResponse; status?: AccountAnswer; sync?: Map<string, SyncPage> } | null = null;
  private static readonly FIRST_TTL_MS = 60_000;
  /** What a sign-in asks to carry (`include`); a server before #3352 ignores the field. */
  private static readonly FIRST_INCLUDE = ["vaults", "sync", "status"];
  /** #3353 (P7): set by an unlock when shared vaults are due a rotation; rotateDue() runs it after the list is shown. */
  private rotatePending = false;
  private rotating: Promise<void> | null = null;
  /** The last manifest verified per vault, with the cursor it was checked at (kept in the offline copy). */
  private verified = new Map<string, { manifest: VaultManifest; cursor: number }>();
  /**
   * Set when this session saw a server serve an older or incomplete copy of a vault (監査 T-10).
   * From then on every item write is refused with it, until lock(): what the screen shows may be
   * old, and nothing is written (or signed) on top of it.
   */
  rollback: RollbackDetected | null = null;
  /**
   * 監査 T-60: each shared vault's roster as of the vault's `heads` cursor (kept in step with `heads`:
   * every read that moves one moves the other). Absent while the vault's heads are not known.
   */
  private rosters = new Map<string, { revision: number; body: VaultRoster }>();
  /** #3235: the tail of this client's roster writes per vault (writeRoster runs them one after another). */
  private rosterWrites = new Map<string, Promise<void>>();

  /**
   * How requests reach the server (v0.40). The global fetch by default; the
   * command line and the local MCP put torFetch() from "@cap/core/tor" here.
   */
  fetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

  /**
   * 監査 T-59: sign in with a device key (src/proof.ts). The session is then bound to this client: each request
   * is signed with a private key that cannot be read out, and a copied token is useless elsewhere. Off by
   * default; an app that keeps the key along with the token (the web vault: IndexedDB) turns it on.
   */
  bindSessions = false;
  /**
   * With bindSessions: make the session key exportable once so the app can keep it outside memory
   * (the command line and the local MCP put it in the OS credential store, proof.ts sessionKeyToStore).
   * Apps that can keep a CryptoKey itself (IndexedDB) leave this off.
   */
  storableSessionKeys = false;
  /** The key the open session is bound to; null for an unbound session. */
  sessionKey: CryptoKeyPair | null = null;
  /** Server clock minus this device's clock (ms), learnt at sign-in and from a "proof expired" answer. */
  private clockSkew = 0;

  /**
   * #3354 (点検書 P12・設計 D8): told how long each step of a sign-in or unlock took, so an app can keep the
   * times on the device (passkey.log, the settings' diagnostics, CAP_TIMING). Steps: prelogin, kdf, login,
   * second_wait (the person's time in the second step: not part of the total), second, account, renew,
   * vaults, rotate, sync (all vaults together), decrypt. extra carries counts only (vaults, items as a
   * power of ten, round trips, Cf-Placement): never an email, an id, a URL or an item's name.
   * Unset: nothing is measured or called. A callback that throws is ignored.
   */
  onStage: ((name: StageName, ms: number, extra?: StageExtra) => void) | null = null;
  /** Requests sent (each fetch), for the round trips of a step. */
  private roundTrips = 0;
  /** The Cf-Placement of the last answer (where the Worker ran: "local-NRT", "remote-…"). */
  private lastPlacement: string | null = null;

  /** The time now, in ms (performance.now where there is one). */
  private static now(): number {
    return typeof performance !== "undefined" ? performance.now() : Date.now();
  }

  /** Reports a step to onStage. Only the fields of StageExtra get through. */
  private stage(name: StageName, ms: number, extra: StageExtra = {}): void {
    const cb = this.onStage;
    if (!cb) return;
    const out: StageExtra = {};
    for (const k of STAGE_EXTRA_KEYS) {
      const v = extra[k];
      if (typeof v === "number" && Number.isFinite(v)) out[k] = v as never;
      else if (k === "place" && typeof v === "string" && /^[a-z]+(-[A-Z]{3})?$/.test(v)) out.place = v;
    }
    try {
      cb(name, Math.max(0, Math.round(ms)), Object.keys(out).length ? out : undefined);
    } catch {
      /* the timing must never break a sign-in */
    }
  }

  /** Runs fn as one step: its time, round trips and placement go to onStage (also when it fails). */
  private async timed<T>(name: StageName, fn: () => Promise<T>, extra?: (r: T) => StageExtra): Promise<T> {
    if (!this.onStage) return fn();
    const t0 = CapClient.now();
    const rt0 = this.roundTrips;
    this.lastPlacement = null;
    let r: T;
    try {
      r = await fn();
    } catch (e) {
      this.stage(name, CapClient.now() - t0, { rt: this.roundTrips - rt0, failed: 1, ...(this.lastPlacement ? { place: this.lastPlacement } : {}) });
      throw e;
    }
    this.stage(name, CapClient.now() - t0, { rt: this.roundTrips - rt0, ...(this.lastPlacement ? { place: this.lastPlacement } : {}), ...(extra ? extra(r) : {}) });
    return r;
  }

  constructor(baseUrl: string, token: string | null = null) {
    this.baseUrl = checkServerUrl(baseUrl);
    this.token = token;
  }

  /** Sessions of this account (devices signed in). */
  listSessions(): Promise<{ sessions: SessionInfo[] }> {
    return this.call("GET", "/api/sessions");
  }

  /**
   * Signs out one session by id, or every OTHER session when id is omitted. ASVS V7.5.2: needs the
   * master password (its AK is sent; a wrong one is 403).
   */
  async revokeSessions(email: string, password: string, id?: string): Promise<number> {
    const ak = await this.authKeyOf(email, password);
    const r = await this.call<{ revoked: number }>("POST", "/api/sessions/revoke", { ak: toB64url(ak), ...(id ? { id } : {}) });
    return r.revoked;
  }

  get accountId(): string | null {
    return this.keys?.accountId ?? null;
  }

  /** Forget all key material held in memory. */
  lock(): void {
    if (this.keys) {
      this.keys.ak?.fill(0);
      this.keys.sk?.fill(0);
      this.keys.seed2?.fill(0);
      for (const v of this.keys.vaults.values()) v.key.fill(0);
      this.keys.vk.fill(0);
    }
    this.keys = null;
    this.service = false;
    this.rows.clear();
    this.rowsComplete.clear();
    this.heads.clear();
    this.rosters.clear();
    this.verified.clear();
    this.rollback = null;
    this.offline = null;
    this.pending = [];
    this.dkInUse = null;
    this.first = null;
    this.rotatePending = false;
  }

  /**
   * The open session (token and keys) as plain values, for the web vault to carry
   * across a page reload (apps/web/src/ui/keepopen.ts seals it with a key the page
   * cannot read out). null while locked or while an offline copy is open.
   */
  exportSession(): KeptSession | null {
    const k = this.keys;
    if (!k || this.offline || !this.token || this.service) return null;
    return {
      v: 1,
      origin: this.baseUrl,
      token: this.token,
      accountId: k.accountId,
      ak: k.ak ? toB64url(k.ak) : null,
      vk: toB64url(k.vk),
      kdf: k.kdf,
      sk: k.sk ? toB64url(k.sk) : null,
      ...(k.seed2 ? { sk2: toB64url(k.seed2) } : {}),
      vaults: [...k.vaults.values()].map(({ key, ...v }) => ({ ...v, key: toB64url(key) })),
      dk: this.dkInUse,
      ...(this.sessionKey ? { bound: true } : {}),
    };
  }

  /**
   * Opens a session kept by exportSession(); false (and still locked) when it cannot be used. A bound session
   * (s.bound) needs the device key it was bound to (`sessionKey`, kept by the app).
   */
  restoreSession(s: KeptSession, sessionKey: CryptoKeyPair | null = null): boolean {
    if (!s || s.v !== 1 || s.origin !== this.baseUrl || typeof s.token !== "string" || typeof s.accountId !== "string") return false;
    if (s.bound === true && !sessionKey?.privateKey) return false;
    if (typeof s.vk !== "string" || !isKdfParams(s.kdf) || !Array.isArray(s.vaults)) return false;
    this.lock();
    const vaults = new Map<string, VaultEntry>();
    for (const v of s.vaults) {
      const { key, ...info } = v;
      vaults.set(v.id, { ...info, key: fromB64url(key) } as VaultEntry);
    }
    const vk = fromB64url(s.vk);
    const personal = vaults.get(s.accountId);
    if (personal) {
      personal.key.fill(0);
      personal.key = vk;
    }
    this.keys = { accountId: s.accountId, ak: s.ak ? fromB64url(s.ak) : null, vk, kdf: s.kdf, sk: s.sk ? fromB64url(s.sk) : null, vaults };
    if (typeof s.sk2 === "string") this.keys.seed2 = fromB64url(s.sk2);
    this.token = s.token;
    this.sessionKey = s.bound === true ? sessionKey : null;
    this.dkInUse = typeof s.dk === "string" ? s.dk : null;
    return true;
  }

  /** True while an offline copy is open (no network; changes wait in the copy). */
  get isOffline(): boolean {
    return this.offline !== null && this.keys !== null;
  }

  /** Changes made offline that are not on the server yet. */
  get pendingCount(): number {
    return this.pending.length;
  }

  /** A copy of the changes still waiting (after sendPending: what could not be sent). */
  get waiting(): PendingChange[] {
    return this.pending.map((p) => ({ ...p }));
  }

  /** The open offline copy with the changes made since it was opened: save it after every change. */
  get offlineCopy(): OfflineSnapshot | null {
    if (!this.offline || !this.keys) return null;
    const { pending: _old, ...rest } = this.offline;
    return this.pending.length ? { ...rest, pending: this.pending.map((p) => ({ ...p })) } : rest;
  }

  /**
   * The offline copy of what this device can open now (personal and shared
   * vaults; emergency vaults are left out). Needs a full sync() of every vault
   * since the unlock. The salt, KDF parameters and password-wrapped VK are
   * fetched again, so it works after a passkey unlock too; the wrapped
   * private key is checked against the key in memory before it is kept.
   */
  async offlineSnapshot(email: string): Promise<OfflineSnapshot> {
    const k = this.need();
    if (this.offline) throw new Error("the offline copy is open: connect and sign in to refresh it");
    const pre = await this.call<{ salt: string; kdf: KdfParams; device_key?: boolean }>("POST", "/api/prelogin", { email });
    const acct = await this.call<{ account_id: string; wrapped_vk: string; key_only?: boolean }>("GET", "/api/account");
    if (acct.account_id !== k.accountId) throw new Error("the server answered for another account");
    // #1656: the offline copy is opened with the master password, which opens nothing in key-only mode
    if (acct.key_only || !acct.wrapped_vk) throw new KeyOnlyRequired();
    let vr: VaultsResponse | null = null;
    try {
      vr = await this.call<VaultsResponse>("GET", "/api/vaults");
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 404)) throw e;
    }
    if (vr?.wrapped_private_key && k.sk) {
      const sk = await unwrapPrivateKey(k.vk, vr.wrapped_private_key, k.accountId);
      const same = toB64url(await publicKeyOf(sk)) === toB64url(await publicKeyOf(k.sk)) && vr.public_key === toB64url(await publicKeyOf(k.sk));
      sk.fill(0);
      if (!same) throw new Error("the server's key pair for this account does not match this device");
    }
    // #1761: the same for the X-Wing pair, against the seed in memory
    if (vr?.wrapped_private_key_v2 && k.seed2) {
      const seed = await unwrapPrivateKeyV2(k.vk, vr.wrapped_private_key_v2, k.accountId);
      const mine = toB64url(xwingPublicKey(k.seed2));
      const same = toB64url(xwingPublicKey(seed)) === mine && vr.public_key_v2 === mine;
      seed.fill(0);
      if (!same) throw new Error("the server's post-quantum key pair for this account does not match this device");
    }
    if (this.rollback) throw this.rollback;
    const rows: Record<string, OfflineRow[]> = {};
    const cursors: SyncCursors = {};
    const manifests: Record<string, OfflineManifest> = {};
    for (const v of k.vaults.values()) {
      if (v.kind === "emergency") continue;
      const c = this.rowsComplete.get(v.id);
      if (c === undefined) throw new Error("sync the vault before taking an offline copy");
      rows[v.id] = [...(this.rows.get(v.id)?.values() ?? [])];
      cursors[v.id] = c;
      const m = this.verified.get(v.id);
      const head = this.heads.get(v.id);
      if (m && m.cursor === c && head && head.cursor === c) manifests[v.id] = { manifest: { ...m.manifest }, live: [...head.revs] };
    }
    const shared = (vr?.vaults ?? []).filter(
      (v): v is VaultsResponse["vaults"][number] & { wrapped_vault_key: string } => v.kind === "shared" && !!v.wrapped_vault_key && k.vaults.has(v.id),
    );
    return {
      v: 1,
      origin: this.baseUrl,
      email,
      account_id: k.accountId,
      saved_at: Date.now(),
      salt: pre.salt,
      kdf: pre.kdf,
      ...(pre.device_key === true ? { device_key: true } : {}),
      wrapped_vk: acct.wrapped_vk,
      public_key: vr?.public_key ?? null,
      wrapped_private_key: vr?.wrapped_private_key ?? null,
      ...(vr?.public_key_v2 && vr.wrapped_private_key_v2 && k.seed2 ? { public_key_v2: vr.public_key_v2, wrapped_private_key_v2: vr.wrapped_private_key_v2 } : {}),
      ...(k.vaults.get(k.accountId)?.keyGen ? { key_gen: k.vaults.get(k.accountId)!.keyGen } : {}),
      vaults: shared.map((v) => ({ id: v.id, ...(v.key_gen ? { key_gen: v.key_gen } : {}), role: v.role, wrapped_vault_key: v.wrapped_vault_key })),
      rows,
      cursors,
      // what could not be sent yet stays in the copy
      ...(this.pending.length ? { pending: this.pending.map((p) => ({ ...p })) } : {}),
      ...(Object.keys(manifests).length ? { manifests } : {}),
    };
  }

  /**
   * Opens an offline copy with the master password, with no network. Items can
   * be changed where this account may write (v0.23): the changes wait in
   * offlineCopy until sendPending; every call to the server is refused until lock().
   * A passkey cannot open it: only the password-wrapped VK is kept.
   */
  async unlockOffline(snap: OfflineSnapshot, password: string): Promise<void> {
    const ok =
      !!snap && snap.v === 1 && typeof snap.account_id === "string" && typeof snap.salt === "string" && typeof snap.wrapped_vk === "string" &&
      isKdfParams(snap.kdf) && !!snap.rows && typeof snap.rows === "object" && Array.isArray(snap.vaults);
    if (!ok) throw new Error("this offline copy cannot be read (made by another version?)");
    if (!isKdfAcceptable(snap.kdf)) throw new Error("the offline copy's KDF parameters are below the minimum: refused");
    this.lock();
    this.token = null;
    const { mk, dk } = await this.passwordKey(snap.email, password, fromB64url(snap.salt), snap.kdf, snap.device_key === true);
    let vk: Bytes;
    try {
      vk = await unwrapVaultKey(await deriveKek(mk), snap.wrapped_vk, snap.account_id);
    } catch {
      throw new Error("wrong master password");
    } finally {
      mk.fill(0);
    }
    const ownGen = Number.isSafeInteger(snap.key_gen) && snap.key_gen! > 0 ? { keyGen: snap.key_gen! } : {};
    const vaults = new Map<string, VaultEntry>([[snap.account_id, { id: snap.account_id, kind: "personal", role: "owner", key: vk, ...ownGen }]]);
    let sk: Bytes | null = null;
    let seed2: Bytes | null = null;
    try {
      // #1761: the X-Wing seed, checked against the copy's public key as the v1 pair is
      if (snap.wrapped_private_key_v2) {
        seed2 = await unwrapPrivateKeyV2(vk, snap.wrapped_private_key_v2, snap.account_id);
        if (toB64url(xwingPublicKey(seed2)) !== snap.public_key_v2) throw new Error("the offline copy's post-quantum key pair does not match");
      }
      if (snap.wrapped_private_key) {
        sk = await unwrapPrivateKey(vk, snap.wrapped_private_key, snap.account_id);
        if (toB64url(await publicKeyOf(sk)) !== snap.public_key) throw new Error("the offline copy's key pair does not match");
        await this.openShared(
          sk,
          snap.account_id,
          { public_key: snap.public_key, wrapped_private_key: snap.wrapped_private_key, vaults: snap.vaults.map((v) => ({ ...v, kind: "shared" as const, role: isRole(v.role) ? v.role : ("read" as const) })) },
          vaults,
          seed2,
        );
      }
    } catch (e) {
      sk?.fill(0);
      seed2?.fill(0);
      for (const v of vaults.values()) v.key.fill(0);
      throw e;
    }
    try {
      await checkOfflineManifests(snap, vaults);
    } catch (e) {
      sk?.fill(0);
      seed2?.fill(0);
      for (const v of vaults.values()) v.key.fill(0);
      throw e;
    }
    this.keys = { accountId: snap.account_id, ak: null, vk, kdf: snap.kdf, sk, seed2, vaults };
    this.offline = snap;
    this.pending = readPending(snap.pending, vaults);
    this.dkInUse = dk;
  }

  /**
   * Sends the changes made in an offline copy of this account (v0.23), in the
   * order they were made, with the ordinary putItem/deleteItem. When the
   * server's version changed meanwhile nothing is overwritten: an edit is saved
   * as a new item next to it, a delete is not done. Stops at the first error
   * that is not such a conflict; what is left stays in offlineSnapshot().
   */
  async sendPending(snap: OfflineSnapshot): Promise<PendingResult> {
    const k = this.need();
    if (this.offline) throw new Error("the offline copy is open: sign in online to send its changes");
    if (snap.account_id !== k.accountId) throw new Error("this offline copy belongs to another account");
    this.pending = readPending(snap.pending, k.vaults);
    const res: PendingResult = { sent: 0, copies: [], kept: [], dropped: (snap.pending?.length ?? 0) - this.pending.length, left: 0 };
    while (this.pending.length) {
      const p = this.pending[0]!;
      const v = k.vaults.get(p.vault_id);
      if (!v || v.role === "read" || v.kind === "emergency") {
        res.dropped++;
        this.pending.shift();
        continue;
      }
      try {
        if (p.op === "put") {
          const body = await decryptItem<ItemBody>(v.key, p.id, p.rev!, { wrapped_ik: p.wrapped_ik!, body: p.body! });
          try {
            await this.putItem(p.id, p.base, body, p.vault_id);
          } catch (e) {
            if (!(e instanceof ApiError && e.status === 409)) throw e;
            const id = newId();
            await this.putItem(id, 0, body, p.vault_id);
            res.copies.push({ vault_id: p.vault_id, id, title: typeof body?.title === "string" ? body.title : "" });
          }
        } else {
          try {
            await this.deleteItem(p.id, p.base, p.vault_id);
          } catch (e) {
            if (e instanceof ApiError && e.status === 404) {
              // already gone
            } else if (e instanceof ApiError && e.status === 409) res.kept.push({ vault_id: p.vault_id, id: p.id });
            else throw e;
          }
        }
      } catch (e) {
        if (e instanceof ApiError && e.status !== 401 && e.status < 500 && e.status !== 429) {
          // the server refuses this change for good (too large, plan limit…): drop it, keep going
          res.dropped++;
          this.pending.shift();
          continue;
        }
        res.left = this.pending.length;
        throw Object.assign(e instanceof Error ? e : new Error(String(e)), { pendingResult: res });
      }
      res.sent++;
      this.pending.shift();
    }
    return res;
  }

  /** An offline change: encrypted here and kept with the copy until sendPending. */
  private async changeOffline(op: "put" | "delete", id: string, currentRevision: number, body: unknown, vaultId: string | undefined): Promise<number> {
    const k = this.need();
    if (this.rollback) throw this.rollback;
    const vid = vaultId ?? this.defaultVault(k);
    const v = k.vaults.get(vid);
    if (!v) throw new Error("unknown vault");
    if (v.role === "read") throw new Error("this vault is read only for you");
    const i = this.pending.findIndex((p) => p.vault_id === vid && p.id === id);
    const before = i >= 0 ? this.pending[i]! : null;
    const base = before ? before.base : currentRevision;
    if (i >= 0) this.pending.splice(i, 1);
    const rev = currentRevision + 1;
    if (op === "delete") {
      // an item made offline and deleted offline never reaches the server
      if (base > 0) this.pending.push({ op, vault_id: vid, id, base, at: Date.now() });
      return rev;
    }
    const enc = await encryptItem(v.key, id, rev, body);
    this.pending.push({ op, vault_id: vid, id, base, rev, wrapped_ik: enc.wrapped_ik, body: enc.body, at: Date.now() });
    return rev;
  }

  /** Vaults this account can open (personal first). */
  vaults(): VaultInfo[] {
    return [...this.need().vaults.values()].map(({ id, kind, role }) => ({ id, kind, role }));
  }

  /** The personal vault's id (= the account id). */
  get personalVaultId(): string | null {
    return this.service ? null : (this.keys?.accountId ?? null);
  }

  /** True while signed in with a service account token (no personal vault, no master password). */
  get isService(): boolean {
    return this.service && this.keys !== null;
  }

  /** The vault a change goes to when none is named: the personal vault, or for a service account the first it may write. */
  private defaultVault(k: Keys): string {
    if (!this.service) return k.accountId;
    const v = [...k.vaults.values()].find((x) => x.kind === "shared" && x.role !== "read");
    if (!v) throw new Error("this service account may only read: no vault it may write to");
    return v.id;
  }

  /**
   * After the VK is unwrapped: makes sure the account has an X25519 key pair
   * (created here, on the device, the first time) and opens every vault key.
   * The server only ever receives the public key and the private key wrapped
   * by the VK.
   */
  /**
   * Opens the vaults ("vaults", timed for onStage). #3353 (P7): the shared keys that are due a rotation are no
   * longer rotated here, before the list can be shown: rotateDue() does it (the apps call it once the list is up).
   */
  private async openVaults(accountId: string, ak: Bytes | null, vk: Bytes, kdf: KdfParams): Promise<void> {
    await this.timed("vaults", () => this.openVaultKeys(accountId, ak, vk, kdf), () => ({ vaults: this.keys?.vaults.size ?? 0 }));
    this.rotatePending = this.rotationsDue().length > 0;
  }

  /**
   * #3101/#3353: rotates once the shared vaults this account owns that the server marked rotate_due (best effort,
   * "rotate" for onStage). Call it after the unlock's list is shown; a second call while one runs waits for it.
   * Nothing to do (no vault due, or already done since the unlock) resolves at once without a request.
   */
  rotateDue(): Promise<void> {
    if (this.rotating) return this.rotating;
    if (!this.rotatePending || !this.keys) return Promise.resolve();
    this.rotatePending = false;
    const run = this.timed("rotate", () => this.rotateDueVaults())
      .catch(() => {})
      .finally(() => {
        if (this.rotating === run) this.rotating = null;
      });
    this.rotating = run;
    return run;
  }

  /** #3353: keeps a sign-in answer's `first` (or drops the last one when it has none). */
  private keepFirst(r: { first?: unknown } | null | undefined): void {
    this.first = null;
    const f = r?.first as FirstAnswer | undefined;
    if (!f || typeof f !== "object") return;
    const kept: NonNullable<CapClient["first"]> = { at: Date.now() };
    if (f.vaults && typeof f.vaults === "object" && Array.isArray(f.vaults.vaults)) kept.vaults = f.vaults;
    if (f.status && typeof f.status === "object" && typeof f.status.account_id === "string") kept.status = f.status;
    if (f.sync && typeof f.sync === "object") {
      const pages = new Map<string, SyncPage>();
      for (const [id, pg] of Object.entries(f.sync)) {
        // { vault_id, next } (did not fit) is not a page: that vault is read from the server
        if (pg && typeof pg === "object" && Array.isArray((pg as SyncPage).items) && typeof (pg as SyncPage).cursor === "number" && typeof (pg as SyncPage).has_more === "boolean") pages.set(id, pg as SyncPage);
      }
      if (pages.size) kept.sync = pages;
    }
    if (kept.vaults || kept.status || kept.sync) this.first = kept;
  }

  /** #3353: the kept part, once (null when there is none or it is older than FIRST_TTL_MS). */
  private takeFirst<K extends "vaults" | "status">(part: K): NonNullable<CapClient["first"]>[K] | null {
    const f = this.first;
    if (!f || Date.now() - f.at > CapClient.FIRST_TTL_MS) {
      this.first = null;
      return null;
    }
    const v = f[part] ?? null;
    delete f[part];
    return v;
  }

  /** #3353: the kept first page of a vault, once; only for a read that starts at cursor 0. */
  private takeFirstPage(vaultId: string): SyncPage | null {
    const f = this.first;
    if (!f?.sync || Date.now() - f.at > CapClient.FIRST_TTL_MS) return null;
    const pg = f.sync.get(vaultId) ?? null;
    f.sync.delete(vaultId);
    return pg;
  }

  private async openVaultKeys(accountId: string, ak: Bytes | null, vk: Bytes, kdf: KdfParams): Promise<void> {
    const personal: VaultEntry = { id: accountId, kind: "personal", role: "owner", key: vk };
    const vaults = new Map<string, VaultEntry>([[accountId, personal]]);
    let r: VaultsResponse;
    try {
      // #3353: the list the sign-in's answer carried, checked below like a fetched one
      r = this.takeFirst("vaults") ?? (await this.call<VaultsResponse>("GET", "/api/vaults"));
    } catch (e) {
      // A server from before v0.6 has no vaults: the personal vault is all there is.
      if (e instanceof ApiError && e.status === 404) {
        this.keys = { accountId, ak, vk, kdf, sk: null, vaults };
        return;
      }
      throw e;
    }
    let sk: Bytes;
    if (!r.public_key || !r.wrapped_private_key) {
      const kp = await generateAccountKeyPair();
      try {
        await this.call("PUT", "/api/account/keys", {
          public_key: toB64url(kp.publicKey),
          wrapped_private_key: await wrapPrivateKey(vk, kp.privateKey, accountId),
        });
        sk = kp.privateKey;
      } catch (e) {
        kp.privateKey.fill(0);
        // Another device set it first: use that one.
        if (!(e instanceof ApiError && e.status === 409)) throw e;
        return this.openVaultKeys(accountId, ak, vk, kdf);
      }
    } else {
      sk = await unwrapPrivateKey(vk, r.wrapped_private_key, accountId);
      // The server must not hand out a public key that is not ours (others seal vault keys to it).
      if (toB64url(await publicKeyOf(sk)) !== r.public_key) {
        sk.fill(0);
        throw new Error("the server's public key for this account does not match its private key");
      }
    }
    let seed2: Bytes | null;
    try {
      seed2 = await this.openKeysV2(accountId, vk, r);
    } catch (e) {
      sk.fill(0);
      throw e;
    }
    // Audit T-11: a recovery makes a new VK and raises the personal vault's key generation.
    const own = r.vaults.find((v) => v.id === accountId);
    if (own?.key_gen) personal.keyGen = own.key_gen;
    await this.openShared(sk, accountId, r, vaults, seed2);
    this.keys = { accountId, ak, vk, kdf, sk, seed2, vaults };
  }

  /**
   * #1761 (audit T-60, PQ_SHARING.md §2.1 / §3.5 phase 1): the account's X-Wing key pair.
   * The first unlock against a server that stores v2 keys makes the seed here, wraps it
   * under the VK and uploads it once (PUT /api/account/keys/v2; another device that was
   * first wins, 409, and its pair is used). Afterwards the device refuses to unlock when
   * the server's public key is not the one its seed makes — as for the v1 key, since
   * others will seal vault keys to it. null against a server from before v2 keys.
   */
  private async openKeysV2(accountId: string, vk: Bytes, r: VaultsResponse, again = false): Promise<Bytes | null> {
    // a server before #1759 does not send the fields at all
    if (r.public_key_v2 === undefined && r.wrapped_private_key_v2 === undefined) return null;
    if (r.public_key_v2 && r.wrapped_private_key_v2) {
      const seed = await unwrapPrivateKeyV2(vk, r.wrapped_private_key_v2, accountId);
      if (toB64url(xwingPublicKey(seed)) !== r.public_key_v2) {
        seed.fill(0);
        throw new Error("the server's post-quantum public key for this account does not match its private key");
      }
      return seed;
    }
    if (r.public_key_v2 || r.wrapped_private_key_v2) throw new Error("the server holds half of this account's post-quantum key pair");
    if (again) throw new Error("the server refused this account's post-quantum key pair but has none on file");
    const kp = xwingKeyPair();
    try {
      await this.call("PUT", "/api/account/keys/v2", {
        public_key_v2: toB64url(kp.publicKey),
        wrapped_private_key_v2: await wrapPrivateKeyV2(vk, kp.seed, accountId),
      });
      return kp.seed;
    } catch (e) {
      kp.seed.fill(0);
      if (!(e instanceof ApiError && e.status === 409)) throw e;
      // Another device set it first: use that one (checked like any other).
      return this.openKeysV2(accountId, vk, await this.call<VaultsResponse>("GET", "/api/vaults"), true);
    }
  }

  /** #1761: this account's X-Wing public key (from the seed on this device, never from the server); null when it has none. */
  myPublicKeyV2(): Bytes | null {
    const k = this.need();
    return k.seed2 ? xwingPublicKey(k.seed2) : null;
  }

  private async openShared(sk: Bytes, accountId: string, r: VaultsResponse, vaults: Map<string, VaultEntry>, seed2: Bytes | null = null): Promise<void> {
    for (const v of r.vaults) {
      if (v.id === accountId) continue;
      if (v.kind !== "shared" || !v.wrapped_vault_key) continue;
      try {
        // #1762: a v1 or v2 (X-Wing) seal, each opened with the matching own key
        let key = await openVaultKeyAny({ privateKey: sk, ...(seed2 ? { seed: seed2 } : {}) }, v.wrapped_vault_key, v.id, accountId);
        const old = vaults.get(v.id);
        if (old && sameBytes(old.key, key)) {
          // the same key: a read or write still running holds the old entry's bytes, so they are kept, not
          // zeroed (zeroing them made that read check the manifest with an all-zero key = a false "mac" rollback, #2030)
          key.fill(0);
          key = old.key;
        } else old?.key.fill(0);
        vaults.set(v.id, { id: v.id, kind: "shared", role: v.role, key, keyGen: v.key_gen ?? 0, seal2: v.wrapped_vault_key.startsWith("x2."), v1Off: !!v.v1_off, rotateDue: !!v.rotate_due });
      } catch {
        // A key that does not open is skipped; the rest of the vault still works.
      }
    }
  }

  /**
   * Fetches the shared vault keys again (after a rotation, a role change or
   * being added to a vault). Shared vaults this account no longer belongs to
   * are dropped. The personal vault and emergency vaults are kept.
   */
  async reloadVaults(): Promise<void> {
    const k = this.need();
    if (!k.sk) return;
    const r = await this.call<VaultsResponse>("GET", "/api/vaults");
    const listed = new Set(r.vaults.map((v) => v.id));
    for (const [id, v] of k.vaults) {
      if (v.kind === "shared" && !listed.has(id)) {
        v.key.fill(0);
        k.vaults.delete(id);
      }
    }
    await this.openShared(k.sk, k.accountId, r, k.vaults, k.seed2 ?? null);
  }

  /** Creates a shared vault owned by this account; add members with addVaultMember. */
  async createSharedVault(): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support vaults");
    const id = newId();
    const key = newVaultKey();
    // #1811 (PQ_SHARING.md §3.5 phase 2): a new vault's key is sealed to this account's own X-Wing key when it has one
    await this.call("POST", "/api/vaults", {
      vault_id: id,
      wrapped_vault_key: k.seed2 ? await sealVaultKeyV2(xwingPublicKey(k.seed2), key, id, k.accountId) : await sealVaultKey(await publicKeyOf(k.sk), key, id, k.accountId),
    });
    k.vaults.set(id, { id, kind: "shared", role: "owner", key, keyGen: 0, seal2: !!k.seed2 });
    return id;
  }

  // ---------- shared vault members (v0.8) ----------

  /** This account's key fingerprint: what others compare before sealing a vault key to it. */
  async myFingerprint(): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support vaults");
    // #1763: the fingerprint of the key others seal to: X-Wing once this account has one
    return k.seed2 ? keyFingerprintV2(xwingPublicKey(k.seed2)) : keyFingerprint(await publicKeyOf(k.sk));
  }

  /**
   * The account a contact code names, with its keys (#1763). v1: the key is the one in the code and the
   * server only confirms the account holds it. v2: the code carries the hash of the X-Wing key; the key
   * comes from the server and is refused unless it hashes to that value (ContactKeyMismatch), so the server
   * can only answer with the key the code commits to. The v1 key the server lists with it is kept for the
   * server's rows; nothing is sealed to it when the v2 key is there.
   */
  private async resolveContact(code: string): Promise<{ version: 1 | 2; accountId: string; email: string; pk1: Bytes; pk2: Bytes | null }> {
    const c = parseAnyContactCode(code);
    if (c.version === 1) {
      const pub = toB64url(c.publicKey);
      const r = await this.call<{ email: string }>("GET", `/api/contacts/${encodeURIComponent(c.accountId)}?public_key=${pub}`);
      return { version: 1, accountId: c.accountId, email: r.email, pk1: c.publicKey, pk2: null };
    }
    const r = await this.call<{ email: string; public_key: string | null; public_key_v2: string | null }>(
      "GET",
      `/api/contacts/${encodeURIComponent(c.accountId)}?key_hash=${toB64url(c.keyHash)}`,
    );
    let pk1: Bytes;
    let pk2: Bytes;
    try {
      pk1 = fromB64url(r.public_key ?? "");
      pk2 = fromB64url(r.public_key_v2 ?? "");
    } catch {
      throw new ContactKeyMismatch();
    }
    if (pk1.length !== 32 || !(await contactKeyMatches(c.keyHash, pk2))) throw new ContactKeyMismatch();
    return { version: 2, accountId: c.accountId, email: r.email, pk1, pk2 };
  }

  /**
   * Who a contact code belongs to, and its fingerprint, before anything is
   * sealed to it. The fingerprint is computed here from the key in the code
   * (not from what the server says); the server only confirms that the
   * account holds that key and tells its email.
   */
  async previewContact(code: string): Promise<ContactPreview> {
    const c = await this.resolveContact(code);
    return {
      accountId: c.accountId,
      email: c.email,
      publicKey: toB64url(c.pk1),
      publicKeyV2: c.pk2 ? toB64url(c.pk2) : null,
      fingerprint: c.pk2 ? await keyFingerprintV2(c.pk2) : await keyFingerprint(c.pk1),
      version: c.version,
    };
  }

  /**
   * Members of a shared vault, each with a fingerprint computed on this device and the state of the
   * listed key against the vault's roster (監査 T-60): ✔ checked, ⚠ changed since it was checked, or
   * not checked. The roster is read under the vault manifest, so an older copy is RollbackDetected.
   */
  async vaultMembers(vaultId: string): Promise<VaultMember[]> {
    const k = this.need();
    const r = await this.call<{ members: (Omit<VaultMember, "fingerprint" | "fingerprint_version" | "check" | "checked_by" | "checked_at" | "public_key_v2"> & { public_key_v2?: string | null })[] }>(
      "GET",
      `/api/vaults/${encodeURIComponent(vaultId)}/members`,
    );
    const v = k.vaults.get(vaultId);
    const pins = v?.kind === "shared" ? (await this.freshRoster(v)).body.members : {};
    const own = k.sk ? toB64url(await publicKeyOf(k.sk)) : null;
    const own2 = k.seed2 ? toB64url(xwingPublicKey(k.seed2)) : null;
    return Promise.all(
      r.members.map(async (m) => {
        const pin = Object.hasOwn(pins, m.account_id) ? pins[m.account_id] : undefined;
        const pk2 = typeof m.public_key_v2 === "string" ? m.public_key_v2 : null;
        let fp2: string | null = null;
        try {
          fp2 = pk2 ? await keyFingerprintV2(fromB64url(pk2)) : null;
        } catch {
          fp2 = null; // a malformed v2 key: shown with the v1 fingerprint; a v2 pin then reads as changed
        }
        return {
          ...m,
          public_key_v2: fp2 ? pk2 : null,
          fingerprint: fp2 ?? (await keyFingerprint(fromB64url(m.public_key))),
          fingerprint_version: fp2 ? (2 as const) : (1 as const),
          check: memberCheck(m.account_id, m.public_key, pin, k.accountId, own, fp2 ? pk2 : null, own2),
          checked_by: pin?.checked_by ?? null,
          checked_at: pin?.checked_by ? pin.checked_at : null,
        };
      }),
    );
  }

  /**
   * Owner: records that `publicKey` (base64url, the key shown with the fingerprint that was just compared
   * aloud) is this member's checked key (監査 T-60). For members of vaults made before the roster, and to
   * accept a key that changed after comparing the new fingerprint again. Only the key that was shown is
   * pinned: when the server lists another one by now, this refuses.
   */
  async confirmVaultMember(vaultId: string, accountId: string, publicKey: string, publicKeyV2: string | null = null): Promise<void> {
    const k = this.need();
    const v = this.sharedVault(vaultId);
    if (v.role !== "owner") throw new Error("only an owner of the vault can confirm a member's key");
    if (accountId === k.accountId) throw new Error("your own key is checked by this device");
    const listed = (await this.vaultMembers(vaultId)).find((m) => m.account_id === accountId);
    if (!listed) throw new Error("not a member of this vault");
    if (listed.public_key !== publicKey || (publicKeyV2 !== null && listed.public_key_v2 !== publicKeyV2))
      throw new Error("the member's key changed while you were comparing: compare the fingerprint again");
    // #1763: the fingerprint shown covers the v2 key when there is one; only then is that key pinned
    await this.pinMember(vaultId, accountId, publicKey, "code+voice", listed.fingerprint_version === 2 ? publicKeyV2 : null);
  }

  /** Writes one member's pin into the vault's roster (sealed key first, then this; see addVaultMember). */
  private async pinMember(vaultId: string, accountId: string, publicKey: string, how: PinHow, publicKeyV2: string | null = null, opts: { sealed2?: boolean } = {}): Promise<void> {
    const k = this.need();
    const own = k.sk ? toB64url(await publicKeyOf(k.sk)) : null;
    await this.writeRoster(vaultId, (r) => {
      const was = Object.hasOwn(r.members, accountId) ? r.members[accountId] : undefined;
      const at = Math.floor(Date.now() / 1000);
      r.members[accountId] = { pk1: publicKey, pk2: publicKeyV2 ?? (was?.pk1 === publicKey ? was.pk2 : null), checked_by: k.accountId, checked_at: at, how };
      // #1811: the vault key was just sealed with v2 to this key (a v2 contact code), at the current key generation
      if (opts.sealed2 && publicKeyV2) r.sealed2 = [...new Set([...(r.sealed2 ?? []), accountId])];
      // the pinning owner's own key, from its private key (never from the server), so that other members
      // (who never compared it) can still rotate to it; a device writes only its own entry this way (§3.4)
      if (own && !(Object.hasOwn(r.members, k.accountId) && r.members[k.accountId]!.pk1 === own))
        r.members[k.accountId] = { pk1: own, pk2: null, checked_by: k.accountId, checked_at: at, how: "code" };
    });
  }

  /** Reads one roster row as sync / pullHeads see it. A deleted or unreadable row counts as an empty roster (its revision is kept for the next write). */
  private async readRosterRow(
    v: VaultEntry,
    it: { revision: number; deleted: boolean; wrapped_ik?: string | null; body?: string | null; trashed?: boolean },
  ): Promise<{ revision: number; body: VaultRoster }> {
    if (it.deleted || it.trashed || !it.wrapped_ik || !it.body) return { revision: it.revision, body: emptyRoster() };
    try {
      return { revision: it.revision, body: parseRoster(await decryptItem(v.key, ROSTER_ID, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body })) };
    } catch {
      return { revision: it.revision, body: emptyRoster() };
    }
  }

  /** The vault's roster as the server has it now, checked against the vault manifest. */
  private async freshRoster(v: VaultEntry): Promise<{ revision: number; body: VaultRoster }> {
    await this.pullHeads(v);
    const r = this.rosters.get(v.id);
    return r ? { revision: r.revision, body: parseRoster(structuredClone(r.body)) } : { revision: 0, body: emptyRoster() };
  }

  /**
   * Changes the roster (read fresh, changed here, written back; another device's write in between starts
   * over, up to 3 times). `change` returning false means the fresh roster needs nothing: no write.
   *
   * #3235: this client's own roster writes of one vault go one after another. Two at once (the unlock's
   * upgradeMyRosterKeys and the Sharing page's, or a rotation's sealed2) raced: the first write's
   * updateManifest moves the vault's sync cursor past the new roster row before this.rosters holds it, so
   * the second's freshRoster saw nothing new, kept the old revision and got 409 three times in a row.
   */
  private writeRoster(vaultId: string, change: (r: VaultRoster) => void | false): Promise<void> {
    const prev = this.rosterWrites.get(vaultId) ?? Promise.resolve();
    const run = prev.then(() => this.writeRosterNow(vaultId, change));
    const tail = run.catch(() => undefined);
    this.rosterWrites.set(vaultId, tail);
    void tail.then(() => {
      if (this.rosterWrites.get(vaultId) === tail) this.rosterWrites.delete(vaultId);
    });
    return run;
  }

  private async writeRosterNow(vaultId: string, change: (r: VaultRoster) => void | false): Promise<void> {
    if (this.rollback) throw this.rollback;
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      const cur = await this.freshRoster(v);
      if (change(cur.body) === false) return;
      try {
        const revision = await this.putItem(ROSTER_ID, cur.revision, cur.body, vaultId);
        if (this.heads.has(vaultId)) this.rosters.set(vaultId, { revision, body: cur.body });
        return;
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409) || attempt >= 2) throw e;
      }
    }
  }

  /**
   * Owner: adds a member by their contact code. Show previewContact(code)'s
   * fingerprint first and let the person confirm it matches what the member
   * reads from their own screen. The vault key is sealed here, to the key in
   * the code.
   */
  async addVaultMember(vaultId: string, code: string, role: VaultRole, opts: { how?: "code+voice" | "code" } = {}): Promise<void> {
    const k = this.need();
    // #1763: a v2 code is checked against the key the server answers with before anything is sealed
    const parsed = parseAnyContactCode(code);
    if (parsed.accountId === k.accountId) throw new Error("you are already a member");
    const c = parsed.version === 1 ? { accountId: parsed.accountId, pk1: parsed.publicKey, pk2: null } : await this.resolveContact(code);
    const { accountId, pk1: publicKey, pk2 } = c;
    // #1765: an all-v2 vault takes no v1 seal — refused here, before anything is sealed or sent
    if (!pk2 && (await this.vaultV1Off(vaultId))) throw new OldKeyMembers([{ accountId, email: "" }]);
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      try {
        await this.call("POST", `/api/vaults/${encodeURIComponent(vaultId)}/members`, {
          account_id: accountId,
          public_key: toB64url(publicKey),
          role,
          key_gen: v.keyGen ?? 0,
          wrapped_vault_key: pk2 ? await sealVaultKeyV2(pk2, v.key, vaultId, accountId) : await sealVaultKey(publicKey, v.key, vaultId, accountId),
        });
        break;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
    // 監査 T-60: the key from the code (the one sealed to) goes into the roster, under the vault key
    try {
      await this.pinMember(vaultId, accountId, toB64url(publicKey), opts.how ?? "code", pk2 ? toB64url(pk2) : null, { sealed2: !!pk2 });
    } catch (e) {
      throw new PinNotSaved(accountId, e);
    }
  }

  /** Owner: changes a member's role. The last owner cannot step down. */
  async setVaultMemberRole(vaultId: string, accountId: string, role: VaultRole): Promise<void> {
    await this.call("PATCH", `/api/vaults/${encodeURIComponent(vaultId)}/members/${encodeURIComponent(accountId)}`, { role });
  }

  /**
   * Owner: removes a member and rotates the vault key. A new key is made here,
   * sealed to every remaining member and every live item's IK is re-wrapped
   * under it. The server applies it all at once or not at all; when the vault
   * changed meanwhile this starts over (up to 3 times).
   *
   * 監査 T-60: the new key is sealed to the key pinned in the vault's roster
   * (the one an owner checked), never to the key the server lists. When the
   * listed key of a remaining member differs from the pin, nothing is sent
   * (MemberKeyChanged). Members without a pin are sealed to the listed key only
   * with `allowUnchecked` (after the person ticked "continue without checking");
   * otherwise UncheckedMembers is thrown before anything is sent.
   */
  async removeVaultMember(vaultId: string, accountId: string, opts: { allowUnchecked?: boolean } = {}): Promise<void> {
    const k = this.need();
    const own = k.sk ? toB64url(await publicKeyOf(k.sk)) : null;
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      // vaultMembers reads the roster fresh (under the manifest check) and compares each listed key
      const members = (await this.vaultMembers(vaultId)).filter((m) => m.account_id !== accountId);
      const pins = this.rosters.get(vaultId)?.body.members ?? {};
      const changed = members.filter((m) => m.check === "changed");
      if (changed.length) throw new MemberKeyChanged(changed.map((m) => ({ accountId: m.account_id, email: m.email })));
      const unchecked = members.filter((m) => m.check === "unchecked");
      if (unchecked.length && !opts.allowUnchecked) throw new UncheckedMembers(unchecked.map((m) => ({ accountId: m.account_id, email: m.email })));
      const items = await this.rawItems(vaultId);
      const v2Only = !!v.v1Off || this.allV2(v, members, this.rosters.get(vaultId)?.body ?? emptyRoster());
      const next = newVaultKey();
      try {
        const { sealed, v2 } = await this.sealToMembers(vaultId, members, pins, own, next, v2Only);
        const rewrapped = [];
        for (const it of items) {
          const ik = await unwrap(v.key, it.wrapped_ik, LABEL.ikAad(it.id));
          rewrapped.push({ id: it.id, revision: it.revision, wrapped_ik: await wrap(next, ik, LABEL.ikAad(it.id)) });
          ik.fill(0);
        }
        const r = await this.call<{ key_gen: number }>(
          "DELETE",
          `/api/vaults/${encodeURIComponent(vaultId)}/members/${encodeURIComponent(accountId)}`,
          { key_gen: v.keyGen ?? 0, members: sealed, items: rewrapped },
        );
        v.key.fill(0);
        k.vaults.set(vaultId, { ...v, key: next, keyGen: r.key_gen, seal2: !!k.seed2 });
        // the manifest is signed again under the new key (old members keep only the old one)
        await this.updateManifest(vaultId);
        // the removed member's pin is no longer needed, and the roster records who is sealed with v2 now
        // (best effort: a stale pin of a non-member is ignored; a missing sealed2 only costs one more rotation)
        try {
          await this.writeRoster(vaultId, (r) => {
            delete r.members[accountId];
            r.sealed2 = v2;
          });
        } catch {
          /* left as is */
        }
        return;
      } catch (e) {
        next.fill(0);
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /**
   * Seals a new vault key to each member for a rotation (監査 T-60). Pinned keys only, never the listed
   * ones: the v2 (X-Wing) key of the roster where the member upgraded (§3.4 — written by the member's own
   * device), the pinned v1 key otherwise; this device's own keys come from its private keys. A key the
   * server lists for a member (v1 or v2) is used only for an unchecked member the caller allowed.
   */
  private async sealToMembers(
    vaultId: string,
    members: VaultMember[],
    pins: VaultRoster["members"],
    own: string | null,
    next: Bytes,
    v2Only = false,
  ): Promise<{ sealed: Record<string, string>; v2: string[] }> {
    const k = this.need();
    const sealed: Record<string, string> = {};
    const v2: string[] = [];
    // #1765 (phase 3): in an all-v2 vault nobody gets a v1 seal — #1818: service accounts included (one made
    // before #1818 has no X-Wing key: it stops here, and the owner makes a new one)
    if (v2Only) {
      const old = members.filter((m) => {
        if (m.check === "self") return !k.seed2;
        const pin = Object.hasOwn(pins, m.account_id) ? pins[m.account_id] : undefined;
        return m.check === "checked" ? !pin?.pk2 : !m.public_key_v2;
      });
      if (old.length) throw new OldKeyMembers(old.map((m) => ({ accountId: m.account_id, email: m.email })));
    }
    for (const m of members) {
      const pin = Object.hasOwn(pins, m.account_id) ? pins[m.account_id] : undefined;
      if (m.check === "self" && k.seed2) {
        sealed[m.account_id] = await sealVaultKeyV2(xwingPublicKey(k.seed2), next, vaultId, m.account_id);
        v2.push(m.account_id);
        continue;
      }
      // a pk2 appears in the roster only from a device holding the vault key (normally the member's own: §3.4)
      if (m.check === "checked" && pin?.pk2) {
        sealed[m.account_id] = await sealVaultKeyV2(fromB64url(pin.pk2), next, vaultId, m.account_id);
        v2.push(m.account_id);
        continue;
      }
      // unchecked (allowed by the caller) in an all-v2 vault: the listed v2 key, as the listed v1 key otherwise
      if (v2Only && m.check !== "self" && m.check !== "checked" && m.public_key_v2) {
        sealed[m.account_id] = await sealVaultKeyV2(fromB64url(m.public_key_v2), next, vaultId, m.account_id);
        continue;
      }
      const key = m.check === "self" ? own! : m.check === "checked" ? (pin?.pk1 ?? null) : m.public_key; // unchecked, allowed by the caller
      if (!key) throw new MemberKeyChanged([{ accountId: m.account_id, email: m.email }]);
      sealed[m.account_id] = await sealVaultKey(fromB64url(key), next, vaultId, m.account_id);
    }
    return { sealed, v2 };
  }

  /**
   * Member (#1762, PQ_SHARING.md §3.4): writes this account's own X-Wing key into the roster of every
   * shared vault it can write, as its own entry (`how: "upgrade"`, `checked_by` = itself) next to the v1
   * key it already has. Only a device holding the vault key can write the roster, and it writes only its
   * own entry, so a v2 key the server invents for someone never gets here. Returns the vaults changed.
   */
  async upgradeMyRosterKeys(): Promise<string[]> {
    const k = this.need();
    if (!k.sk || !k.seed2) return [];
    const pk1 = toB64url(await publicKeyOf(k.sk));
    const pk2 = toB64url(xwingPublicKey(k.seed2));
    const done: string[] = [];
    for (const v of [...k.vaults.values()]) {
      if (v.kind !== "shared" || v.role === "read") continue;
      const cur = (await this.freshRoster(v)).body.members;
      const mine = Object.hasOwn(cur, k.accountId) ? cur[k.accountId] : undefined;
      if (mine?.pk1 === pk1 && mine.pk2 === pk2) continue;
      let wrote = false;
      await this.writeRoster(v.id, (r) => {
        const now = Object.hasOwn(r.members, k.accountId) ? r.members[k.accountId] : undefined;
        if (now?.pk1 === pk1 && now.pk2 === pk2) return false; // another call here wrote it meanwhile
        r.members[k.accountId] = { pk1, pk2, checked_by: k.accountId, checked_at: Math.floor(Date.now() / 1000), how: "upgrade" };
        wrote = true;
      });
      if (wrote) done.push(v.id);
    }
    return done;
  }

  /**
   * Owner (#1762, PQ_SHARING.md §3.5 phase 2): re-seals the vault key to the v2 keys pinned in the roster
   * by rotating it once with nobody removed — the old key was sealed with X25519 and may already be
   * harvested, so items written afterwards are under a key that never was. Members without a v2 pin stay
   * on v1. Does nothing (false) when every member with a v2 pin is already sealed with v2. The same
   * checks as removeVaultMember: a listed key that differs from its pin stops it (MemberKeyChanged),
   * unchecked members need `allowUnchecked`.
   */
  /**
   * #1811: whether upgradeVault would re-seal anything — some member with a checked v2 key (or this account,
   * with its own) still holds a v1 seal of the current key. For the owner's screen; reads the members and the roster.
   */
  async vaultUpgradePending(vaultId: string): Promise<boolean> {
    const v = this.sharedVault(vaultId);
    if (v.role !== "owner") return false;
    const members = await this.vaultMembers(vaultId);
    return this.v2Pending(v, members, this.rosters.get(vaultId)?.body ?? emptyRoster());
  }

  /**
   * #1765 (PQ_SHARING.md §3.5 phase 3): every person in the vault holds a v2 seal of the current key, by the
   * roster (written under the vault key, so the server cannot fake it) — this account by its own seal. #1818: a
   * service account in the vault must hold one too (it is not counted towards V1_OFF_MIN_PEOPLE, but one made
   * before #1818, on v1 only, keeps the vault open to v1 — the server's V1_OFF_SQL is the same). The server's
   * `v1_off` flag only ever adds to this. A vault with only its owner does not count (V1_OFF_MIN_PEOPLE): it
   * stays open to members on older apps.
   */
  private allV2(v: VaultEntry, members: VaultMember[], roster: VaultRoster): boolean {
    const has2 = new Set(roster.sealed2 ?? []);
    const people = members.filter((m) => !isServiceMember(m));
    return people.length >= V1_OFF_MIN_PEOPLE && members.every((m) => (m.check === "self" ? !!v.seal2 : has2.has(m.account_id)));
  }

  /** #1765: whether the vault takes only v2 seals now (for the screens: an old contact code is refused). */
  async vaultV1Off(vaultId: string): Promise<boolean> {
    const v = this.sharedVault(vaultId);
    if (v.v1Off) return true;
    const members = await this.vaultMembers(vaultId);
    return this.allV2(v, members, this.rosters.get(vaultId)?.body ?? emptyRoster());
  }

  private v2Pending(v: VaultEntry, members: VaultMember[], roster: VaultRoster): boolean {
    const k = this.need();
    const has2 = new Set(roster.sealed2 ?? []);
    return members.some((m) => {
      const pin = Object.hasOwn(roster.members, m.account_id) ? roster.members[m.account_id] : undefined;
      if (m.check === "self") return !!k.seed2 && !has2.has(m.account_id) && !v.seal2;
      return m.check === "checked" && !!pin?.pk2 && !has2.has(m.account_id);
    });
  }

  async upgradeVault(vaultId: string, opts: { allowUnchecked?: boolean } = {}): Promise<boolean> {
    return this.rotateShared(vaultId, opts, true);
  }

  /**
   * #3101: rotates the vault key with nobody removed (the same work as upgradeVault, whether or not a
   * member is waiting for a v2 seal). Run after a loan ends: the borrower held the old key.
   */
  async rotateVault(vaultId: string, opts: { allowUnchecked?: boolean } = {}): Promise<void> {
    await this.rotateShared(vaultId, opts, false);
  }

  /**
   * #3101: after an unlock, each shared vault this account owns and the server marked rotate_due (a loan of it
   * ended) gets one rotation. Best effort: a vault whose members need a check first (UncheckedMembers,
   * MemberKeyChanged) or a failed call stays in rotationsDue() for the screens; the unlock itself goes on.
   */
  private async rotateDueVaults(): Promise<void> {
    const k = this.keys;
    if (!k) return;
    for (const v of [...k.vaults.values()]) {
      if (v.kind !== "shared" || v.role !== "owner" || !v.rotateDue) continue;
      try {
        await this.rotateVault(v.id);
        const now = k.vaults.get(v.id);
        if (now) now.rotateDue = false;
      } catch {
        /* left for rotationsDue() */
      }
    }
  }

  /** #3101: shared vaults this account owns whose key still needs a rotation after a loan ended. */
  rotationsDue(): string[] {
    return [...this.need().vaults.values()].filter((v) => v.kind === "shared" && v.role === "owner" && v.rotateDue).map((v) => v.id);
  }

  private async rotateShared(vaultId: string, opts: { allowUnchecked?: boolean }, onlyIfV2Pending: boolean): Promise<boolean> {
    const k = this.need();
    const own = k.sk ? toB64url(await publicKeyOf(k.sk)) : null;
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      if (v.role !== "owner") throw new Error("only an owner of the vault can re-seal its key");
      const members = await this.vaultMembers(vaultId);
      const roster = this.rosters.get(vaultId)?.body ?? emptyRoster();
      const pins = roster.members;
      if (onlyIfV2Pending && !this.v2Pending(v, members, roster)) return false;
      const changed = members.filter((m) => m.check === "changed");
      if (changed.length) throw new MemberKeyChanged(changed.map((m) => ({ accountId: m.account_id, email: m.email })));
      const unchecked = members.filter((m) => m.check === "unchecked");
      if (unchecked.length && !opts.allowUnchecked) throw new UncheckedMembers(unchecked.map((m) => ({ accountId: m.account_id, email: m.email })));
      const items = await this.rawItems(vaultId);
      const v2Only = !!v.v1Off || this.allV2(v, members, this.rosters.get(vaultId)?.body ?? emptyRoster());
      const next = newVaultKey();
      try {
        const { sealed, v2 } = await this.sealToMembers(vaultId, members, pins, own, next, v2Only);
        const rewrapped = [];
        for (const it of items) {
          const ik = await unwrap(v.key, it.wrapped_ik, LABEL.ikAad(it.id));
          rewrapped.push({ id: it.id, revision: it.revision, wrapped_ik: await wrap(next, ik, LABEL.ikAad(it.id)) });
          ik.fill(0);
        }
        const r = await this.call<{ key_gen: number }>("POST", `/api/vaults/${encodeURIComponent(vaultId)}/rotate`, {
          key_gen: v.keyGen ?? 0,
          members: sealed,
          items: rewrapped,
        });
        v.key.fill(0);
        k.vaults.set(vaultId, { ...v, key: next, keyGen: r.key_gen, seal2: !!k.seed2, rotateDue: false });
        await this.updateManifest(vaultId);
        try {
          await this.writeRoster(vaultId, (ro) => void (ro.sealed2 = v2));
        } catch {
          /* a missing record only costs one more rotation */
        }
        return true;
      } catch (e) {
        next.fill(0);
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /** Live rows of one vault, still encrypted (for re-wrapping item keys). */
  private async rawItems(vaultId: string): Promise<{ id: string; revision: number; wrapped_ik: string }[]> {
    const live = new Map<string, { id: string; revision: number; wrapped_ik: string }>();
    let cursor = 0;
    for (;;) {
      const r = await this.call<{ cursor: number; has_more: boolean; items: { id: string; revision: number; wrapped_ik: string | null; deleted: boolean }[] }>(
        "GET",
        `/api/sync?since=${cursor}&vault=${encodeURIComponent(vaultId)}&trash=1`,
      );
      // trashed rows count as live here: the server re-wraps their keys too
      for (const it of r.items) {
        if (it.deleted || !it.wrapped_ik) live.delete(it.id);
        else live.set(it.id, { id: it.id, revision: it.revision, wrapped_ik: it.wrapped_ik });
      }
      if (r.has_more && r.cursor <= cursor) throw new Error("sync did not advance");
      cursor = r.cursor;
      if (!r.has_more) break;
    }
    return [...live.values()];
  }

  private sharedVault(vaultId: string): VaultEntry {
    const v = this.need().vaults.get(vaultId);
    if (!v || v.kind !== "shared") throw new Error("unknown shared vault");
    return v;
  }

  // ---------- lending a privileged account (#3101, cloud edition; server: apps/server/src/cloud/routes/loans.ts) ----------

  /** Owner: marks a shared vault lendable with a label the operator can read (the vault's own name is encrypted), or with null takes the mark off. */
  async setLendable(vaultId: string, label: string | null, maxMinutes?: number): Promise<void> {
    const path = `/api/vaults/${encodeURIComponent(vaultId)}/lend`;
    if (label === null) await this.call("DELETE", path);
    else await this.call("PUT", path, { label, ...(maxMinutes === undefined ? {} : { max_minutes: maxMinutes }) });
  }

  /** Owner: the lendable mark of their own vault, or null when it is not lent (#3234). */
  async lendMark(vaultId: string): Promise<Lendable | null> {
    const r = await this.call<{ vault_id: string; lendable: boolean; label?: string; max_minutes?: number }>("GET", `/api/vaults/${encodeURIComponent(vaultId)}/lend`);
    return r.lendable && r.label !== undefined && r.max_minutes !== undefined ? { vault_id: r.vault_id, label: r.label, max_minutes: r.max_minutes } : null;
  }

  /** The vaults this account's company lends that it is not in yet. */
  async listLendable(): Promise<{ vaults: Lendable[]; defaultMinutes: number }> {
    const r = await this.call<{ vaults: Lendable[]; default_minutes: number }>("GET", "/api/loans/lendable");
    return { vaults: r.vaults, defaultMinutes: r.default_minutes };
  }

  /** Asks for a lendable vault with a reason, for `minutes` (the server's default when absent). */
  async requestLoan(vaultId: string, reason: string, minutes?: number): Promise<{ id: string; minutes: number }> {
    const r = await this.call<{ id: string; minutes: number }>("POST", `/api/vaults/${encodeURIComponent(vaultId)}/loans`, { reason, ...(minutes === undefined ? {} : { minutes }) });
    return { id: r.id, minutes: r.minutes };
  }

  /** This account's own requests and loans, or (an owner) one vault's. */
  async listLoans(of: { vault: string } | { mine: true } = { mine: true }): Promise<Loan[]> {
    const q = "vault" in of ? `vault=${encodeURIComponent(of.vault)}` : "mine=1";
    return (await this.call<{ loans: Loan[] }>("GET", `/api/loans?${q}`)).loans;
  }

  /**
   * Owner: approves a request. The vault key is sealed here to the key in the borrower's contact code,
   * as addVaultMember does (show previewContact(code)'s fingerprint first): the code must name the
   * account that asked. The server adds a read member for the loan's length.
   */
  async approveLoan(vaultId: string, loanId: string, code: string): Promise<{ expiresAt: number }> {
    const k = this.need();
    const loan = (await this.listLoans({ vault: vaultId })).find((l) => l.id === loanId);
    if (!loan) throw new Error("no such request for this vault");
    const parsed = parseAnyContactCode(code);
    if (parsed.accountId !== loan.borrower_id) throw new Error("the contact code is not the one of the person who asked");
    if (parsed.accountId === k.accountId) throw new Error("you cannot approve your own request");
    const c = parsed.version === 1 ? { accountId: parsed.accountId, pk1: parsed.publicKey, pk2: null } : await this.resolveContact(code);
    if (!c.pk2 && (await this.vaultV1Off(vaultId))) throw new OldKeyMembers([{ accountId: c.accountId, email: "" }]);
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      try {
        const r = await this.call<{ expires_at: number }>("POST", `/api/loans/${encodeURIComponent(loanId)}/approve`, {
          key_gen: v.keyGen ?? 0,
          wrapped_vault_key: c.pk2 ? await sealVaultKeyV2(c.pk2, v.key, vaultId, c.accountId) : await sealVaultKey(c.pk1, v.key, vaultId, c.accountId),
        });
        return { expiresAt: r.expires_at };
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /** Owner: refuses a request. */
  async denyLoan(loanId: string): Promise<void> {
    await this.call("POST", `/api/loans/${encodeURIComponent(loanId)}/deny`);
  }

  /** Borrower: withdraws a request not yet decided. */
  async cancelLoan(loanId: string): Promise<void> {
    await this.call("POST", `/api/loans/${encodeURIComponent(loanId)}/cancel`);
  }

  /** Borrower or owner: ends an active loan now. The borrower's copy of the vault key is dropped here too. */
  async returnLoan(loanId: string): Promise<void> {
    await this.call("POST", `/api/loans/${encodeURIComponent(loanId)}/return`);
    if (this.keys?.sk) await this.reloadVaults();
  }

  /** Owner: "I changed the lent password" after the loan ended. */
  async markLoanChanged(loanId: string): Promise<void> {
    await this.call("POST", `/api/loans/${encodeURIComponent(loanId)}/changed`);
  }

  // ---------- emergency access (v0.7) ----------

  /**
   * The code others use to add this account to a shared vault or name it a trusted contact.
   * #1763: v2 "c2.<account id>.<hash of the X-Wing key>" once this account has an X-Wing key;
   * v1 "<account id>.<X25519 key>" before (or with `version: 1`, the code an older app shows).
   */
  async myContactCode(version?: 1 | 2): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support emergency access");
    if (version !== 1 && k.seed2) return contactCodeV2(k.accountId, xwingPublicKey(k.seed2));
    if (version === 2) throw new Error("this account has no post-quantum key yet");
    return contactCode(k.accountId, await publicKeyOf(k.sk));
  }

  /** Contacts this account trusts, and accounts that trust this one. */
  async emergencyAccess(): Promise<{ trusted: EmergencyContact[]; trustedBy: EmergencyContact[] }> {
    const r = await this.call<{
      trusted: (EmergencyContact & { grantee_pin?: string | null; upgrade?: unknown })[];
      trusted_by: (EmergencyContact & { wrapped_vk: string | null })[];
    }>("GET", "/api/emergency");
    return {
      // #1811: the grantee offered its X-Wing key (resealEmergencyContacts checks and re-seals)
      trusted: r.trusted.map(({ grantee_pin: _p, upgrade, ...rest }) => (upgrade ? { ...rest, upgrade_offered: true as const } : rest)),
      trustedBy: r.trusted_by.map(({ wrapped_vk: _w, ...rest }) => rest),
    };
  }

  /**
   * Names a trusted contact by the code they gave you. The VK is sealed here,
   * to the public key in the code, and only the sealed form leaves the device.
   */
  async addTrustedContact(code: string, access: EmergencyAccessKind, waitDays: number): Promise<string> {
    const k = this.need();
    const parsed = parseAnyContactCode(code);
    if (parsed.accountId === k.accountId) throw new Error("you cannot be your own trusted contact");
    // #1763: a v2 code — the X-Wing key from the server, checked against the code's hash, is sealed to
    const c = parsed.version === 1 ? { accountId: parsed.accountId, pk1: parsed.publicKey, pk2: null } : await this.resolveContact(code);
    const { accountId: granteeId, pk1: publicKey, pk2 } = c;
    const id = newId();
    await this.call("POST", "/api/emergency", {
      id,
      grantee_id: granteeId,
      grantee_public_key: toB64url(publicKey),
      access,
      wait_days: waitDays,
      wrapped_vk: pk2 ? await sealEmergencyKeyV2(pk2, k.vk, k.accountId, granteeId) : await sealEmergencyKey(publicKey, k.vk, k.accountId, granteeId),
      // #1762: the v1 key from the code, kept under our own VK, so a later upgrade is checked against it.
      // A v2 seal needs no upgrade, and its v1 key came from the server: nothing to pin.
      grantee_pin: pk2 ? null : await wrapEmergencyPin(k.vk, publicKey, k.accountId, granteeId),
    });
    return id;
  }

  /**
   * Grantee (#1762, PQ_SHARING.md §3.4): offers this account's X-Wing key to every grantor whose seal is
   * still v1, bound to the v1 key the grantor sealed to by the upgrade tag (static-static X25519 MAC).
   * The grantor's device checks it and re-seals (resealEmergencyContacts). Returns how many were offered.
   */
  async offerEmergencyUpgrades(): Promise<number> {
    const k = this.need();
    if (!k.sk || !k.seed2) return 0;
    const pk2 = xwingPublicKey(k.seed2);
    const r = await this.call<{ trusted_by: (EmergencyContact & { grantor_public_key?: string | null; upgrade_sent?: boolean })[] }>("GET", "/api/emergency");
    let n = 0;
    for (const e of r.trusted_by) {
      if (e.seal === 2 || e.upgrade_sent || e.stale || !e.grantor_public_key) continue;
      const tag = await emergencyUpgradeTag(k.sk, k.accountId, e.account_id, fromB64url(e.grantor_public_key), pk2);
      await this.call("POST", `/api/emergency/${encodeURIComponent(e.id)}/upgrade`, { public_key_v2: toB64url(pk2), tag });
      n++;
    }
    return n;
  }

  /**
   * Grantor (#1762): for each trusted contact that offered its X-Wing key, checks the upgrade tag against
   * the contact's v1 key as pinned under our VK when it was named (never the key the server lists), and
   * only then seals the VK to the X-Wing key, replacing the v1 seal. A tag that does not verify is
   * refused (nothing sent); a contact named before the pin needs a new code.
   */
  async resealEmergencyContacts(): Promise<EmergencyResealResult> {
    const k = this.need();
    const out: EmergencyResealResult = { resealed: [], refused: [], needCode: [] };
    if (!k.sk) return out;
    const r = await this.call<{ trusted: (EmergencyContact & { grantee_pin?: string | null; upgrade?: { public_key_v2: string; tag: string } | null })[] }>(
      "GET",
      "/api/emergency",
    );
    for (const e of r.trusted) {
      if (!e.upgrade || e.seal === 2 || e.stale) continue;
      if (!e.grantee_pin) {
        out.needCode.push(e.id);
        continue;
      }
      let pk1: Bytes;
      try {
        pk1 = await unwrapEmergencyPin(k.vk, e.grantee_pin, k.accountId, e.account_id);
      } catch {
        out.refused.push(e.id);
        continue;
      }
      let pk2: Bytes;
      try {
        pk2 = fromB64url(e.upgrade.public_key_v2);
      } catch {
        out.refused.push(e.id);
        continue;
      }
      if (!(await verifyEmergencyUpgradeTag(k.sk, k.accountId, e.account_id, pk1, pk2, e.upgrade.tag).catch(() => false))) {
        out.refused.push(e.id);
        continue;
      }
      await this.call("PUT", `/api/emergency/${encodeURIComponent(e.id)}/seal`, {
        public_key_v2: e.upgrade.public_key_v2,
        wrapped_vk: await sealEmergencyKeyV2(pk2, k.vk, k.accountId, e.account_id),
      });
      out.resealed.push(e.id);
    }
    return out;
  }

  /** Grantee: ask for access. */
  requestEmergency(id: string): Promise<{ state: EmergencyState; opens_at: number }> {
    return this.call("POST", `/api/emergency/${encodeURIComponent(id)}/request`, {});
  }

  /** Grantor: reject a request (or take back granted access). */
  async rejectEmergency(id: string): Promise<void> {
    await this.call("POST", `/api/emergency/${encodeURIComponent(id)}/reject`, {});
  }

  /** Grantor: approve a request without waiting. */
  async approveEmergency(id: string): Promise<void> {
    await this.call("POST", `/api/emergency/${encodeURIComponent(id)}/approve`, {});
  }

  /** Either side: end it. The server deletes the sealed VK. */
  async removeEmergency(id: string): Promise<void> {
    await this.call("DELETE", `/api/emergency/${encodeURIComponent(id)}`);
  }

  /**
   * Grantee: once access is granted, opens the grantor's personal vault with the
   * VK sealed to this account. It then syncs like any other vault (read-only for
   * "view"). Returns the vault id (= the grantor's account id).
   */
  async openEmergencyVault(id: string): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support emergency access");
    const r = await this.call<{ trusted_by: (EmergencyContact & { wrapped_vk: string | null; key_gen?: number })[] }>("GET", "/api/emergency");
    const e = r.trusted_by.find((x) => x.id === id);
    if (!e) throw new Error("unknown emergency access");
    if (e.stale) throw new Error("this account was recovered since: ask its owner to name you as a trusted contact again");
    if (e.state !== "granted" || !e.wrapped_vk) throw new Error("emergency access is not granted yet");
    const key = await openEmergencyKeyAny({ privateKey: k.sk, ...(k.seed2 ? { seed: k.seed2 } : {}) }, e.wrapped_vk, e.account_id, k.accountId);
    k.vaults.get(e.account_id)?.key.fill(0);
    k.vaults.set(e.account_id, {
      id: e.account_id,
      kind: "emergency",
      role: e.access === "takeover" ? "write" : "read",
      key,
      ...(e.key_gen ? { keyGen: e.key_gen } : {}),
    });
    return e.account_id;
  }

  private vaultKey(vaultId: string | undefined): { id: string; key: Bytes; keyGen: number } {
    const k = this.need();
    const id = vaultId ?? this.defaultVault(k);
    const v = k.vaults.get(id);
    if (!v) throw new Error("unknown vault");
    return { id, key: v.key, keyGen: v.keyGen ?? 0 };
  }

  // ---------- support desk: plain text to the operator (not end-to-end encrypted) ----------

  async supportList(): Promise<SupportTicket[]> {
    return (await this.call<{ tickets: SupportTicket[] }>("GET", "/api/support")).tickets;
  }

  /** `kind`: what it is about (the hosted edition asks it; the open edition keeps it if given). */
  async supportOpen(subject: string, body: string, kind?: string): Promise<SupportTicket> {
    return this.call<SupportTicket>("POST", "/api/support", kind ? { subject, body, kind } : { subject, body });
  }

  async supportGet(id: string): Promise<{ ticket: SupportTicket; messages: SupportMessage[] }> {
    return this.call("GET", `/api/support/${encodeURIComponent(id)}`);
  }

  async supportReply(id: string, body: string): Promise<void> {
    await this.call("POST", `/api/support/${encodeURIComponent(id)}`, { body });
  }

  async supportClose(id: string): Promise<void> {
    await this.call("POST", `/api/support/${encodeURIComponent(id)}/close`, {});
  }

  /**
   * #1671: the whole list of sites that accept passkeys (the server refreshes it daily). Matching items
   * against it is done on the device (passkeyOffers): no item URL is sent.
   */
  async passkeySites(): Promise<{ updated_at: number | null; sites: PasskeySites }> {
    const r = await this.call<{ updated_at?: unknown; sites?: unknown }>("GET", "/api/passkey-sites");
    return { updated_at: typeof r.updated_at === "number" ? r.updated_at : null, sites: r.sites ? normalizePasskeySites(passkeySitesRaw(r.sites)) : {} };
  }

  /** For an edition's own endpoints (signed in as this client). */
  request<T>(method: string, path: string, body?: unknown): Promise<T> {
    return this.call<T>(method, path, body);
  }

  /** #4379 For an edition's endpoint that asks for the master password again: `body` goes with `ak` (the auth key, never the password). */
  async requestWithPassword<T>(method: string, path: string, body: Record<string, unknown>, email: string, password: string): Promise<T> {
    const ak = await this.authKeyOf(email, password);
    return this.call<T>(method, path, { ...body, ak: toB64url(ak) });
  }

  /** #3126 For an edition's endpoint that answers with text (a CSV), signed in as this client. An error answer throws ApiError. */
  async requestText(method: string, path: string): Promise<string> {
    const res = await this.send(method, path, undefined, {});
    const text = await res.text();
    if (!res.ok) {
      let data: { error?: string } = {};
      try {
        if (text) data = JSON.parse(text);
      } catch {
        /* not JSON: the status says it */
      }
      throw new ApiError(res.status, data.error ?? res.statusText, data as Record<string, unknown>);
    }
    return text;
  }

  /** Sends one request (proof, clock skew and reauth retries) and returns the raw answer. */
  private async send(method: string, path: string, body: unknown, headers: Record<string, string>): Promise<Response> {
    if (this.offline) throw new Error(OFFLINE_READ_ONLY);
    // #3353: what a sign-in's answer carried is a copy from before this request: once anything is written (an
    // item, a manifest, keys…) it may be older than what this device knows, so it is not used any more
    if (method !== "GET") this.first = null;
    const h: Record<string, string> = { ...headers };
    if (body !== undefined) h["content-type"] = "application/json";
    if (this.token) h["authorization"] = `Bearer ${this.token}`;
    const text0 = body === undefined ? undefined : JSON.stringify(body);
    const go = async (): Promise<Response> => {
      this.roundTrips++;
      const r = await this.fetch(this.baseUrl + path, { method, headers: h, body: text0 });
      if (this.onStage) this.lastPlacement = r.headers?.get?.("cf-placement") ?? this.lastPlacement;
      return r;
    };
    await this.prove(h, method, this.baseUrl + path, text0);
    let res = await go();
    if (await this.skewed(res)) {
      await this.prove(h, method, this.baseUrl + path, text0);
      res = await go();
    }
    if (await this.reauthAsked(res, h)) {
      await this.prove(h, method, this.baseUrl + path, text0);
      res = await go();
      delete h[REAUTH_HEADER];
    }
    return res;
  }

  private async call<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    const res = await this.send(method, path, body, headers);
    const text = await res.text();
    // A proxy or an error page may answer with something that is not JSON: report the status, not a SyntaxError.
    let data: { error?: string } = {};
    try {
      if (text) data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, res.ok ? "unexpected response" : res.statusText);
    }
    if (!res.ok && res.status === 403 && (data as { key_only?: unknown }).key_only === true) throw new KeyOnlyRequired(data as Record<string, unknown>);
    if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText, data as Record<string, unknown>);
    return data as T;
  }

  /** Adds x-cap-proof when the session is bound (監査 T-59). */
  private async prove(h: Record<string, string>, method: string, url: string, body: string | Uint8Array | undefined): Promise<void> {
    if (this.token && this.sessionKey) h[PROOF_HEADER] = await makeProof(this.sessionKey.privateKey, method, url, body ?? null, Date.now() + this.clockSkew);
  }

  /** A "proof expired" 401 (this device's clock is off, or jumped after sleep): learn the server's time. true = sign again. */
  private async skewed(res: Response): Promise<boolean> {
    if (res.status !== 401 || !this.sessionKey) return false;
    const d = (await res.clone().json().catch(() => null)) as { error?: string; server_time?: unknown } | null;
    if (d?.error !== "proof expired" || typeof d.server_time !== "number") return false;
    this.clockSkew = d.server_time - Date.now();
    return true;
  }

  /** A 403 "reauth required" (ASVS V8.2.4): asks reauthPrompt and puts the auth key in the header. true = send again. */
  private async reauthAsked(res: Response, h: Record<string, string>): Promise<boolean> {
    if (res.status !== 403 || !this.reauthPrompt || h[REAUTH_HEADER]) return false;
    const d = (await res.clone().json().catch(() => null)) as { error?: string } | null;
    if (d?.error !== "reauth required") return false;
    const who = await this.reauthPrompt();
    if (!who) return false;
    const ak = await this.authKeyOf(who.email, who.password);
    h[REAUTH_HEADER] = toB64url(ak);
    ak.fill(0);
    return true;
  }

  /** At sign-in: the server's clock, so the first requests are signed with its time. */
  private learnClock(t: unknown): void {
    if (typeof t === "number" && Number.isFinite(t)) this.clockSkew = t - Date.now();
  }

  /** A new device key for the next sign-in, when bindSessions is on: the pair and the field to send. */
  private async newSessionKeyField(): Promise<{ pair: CryptoKeyPair | null; field: { session_key?: SessionJwk } }> {
    this.sessionKey = null;
    if (!this.bindSessions) return { pair: null, field: {} };
    const { keys, jwk } = await (this.storableSessionKeys ? newStorableSessionKey() : newSessionKey());
    return { pair: keys, field: { session_key: jwk } };
  }

  async prelogin(email: string): Promise<{ salt: Bytes; kdf: KdfParams; deviceKey: boolean }> {
    const r = await this.call<{ salt: string; kdf: KdfParams; device_key?: boolean }>("POST", "/api/prelogin", { email });
    return { salt: fromB64url(r.salt), kdf: r.kdf, deviceKey: r.device_key === true };
  }

  /** The device key this device keeps for the account, or DeviceKeyRequired. */
  private async storedDeviceKey(email: string): Promise<string> {
    const dk = (await this.deviceKeys?.get(email)) ?? null;
    if (!dk) throw new DeviceKeyRequired();
    parseDeviceKey(dk);
    return dk;
  }

  /** Password to MK, with the device key mixed in when the account uses one. */
  private async passwordKey(email: string, password: string, salt: Uint8Array, kdf: KdfParams, deviceKey: boolean): Promise<{ mk: Bytes; dk: string | null }> {
    const dk = deviceKey ? await this.storedDeviceKey(email) : null;
    const mk = await deriveMasterKey(password, salt, kdf);
    if (!dk) return { mk, dk };
    try {
      return { mk: await applyDeviceKey(mk, dk), dk };
    } finally {
      mk.fill(0);
    }
  }

  private async keyFromPassword(email: string, password: string): Promise<{ mk: Bytes; dk: string | null; kdf: KdfParams }> {
    const { salt, kdf, deviceKey } = await this.timed("prelogin", () => this.prelogin(email));
    const pk = await this.timed("kdf", () => this.passwordKey(email, password, salt, kdf, deviceKey), () => ({ kdf_m: kdf.m, kdf_t: kdf.t, kdf_p: kdf.p }));
    return { ...pk, kdf };
  }

  /**
   * Company sign-in (SSO). Open this URL in a browser; the identity provider sends it back with
   * a one-time ticket (mode "web": to the web vault; "code": shown as a code to paste here).
   */
  ssoStartUrl(mode: "web" | "code" = "web"): string {
    return `${this.baseUrl}/api/sso/start?mode=${mode}`;
  }

  /** Which email an SSO ticket is for. Does not spend it; login/register with it do. */
  async ssoTicketEmail(ticket: string): Promise<string> {
    return (await this.call<{ email: string }>("POST", "/api/sso/ticket", { ticket: ticket.trim() })).email;
  }

  /** Creates the account. Returns the recovery code, which must be shown to the user once. */
  async register(
    email: string,
    password: string,
    kdf: KdfParams = DEFAULT_KDF,
    invite?: string,
    ssoTicket?: string,
    turnstile?: string,
    opts: { deviceKey?: boolean } = {},
  ): Promise<{ accountId: string; recoveryCode: string; emailCheck?: "sent" | "failed"; deviceKey?: string }> {
    const accountId = newId();
    const salt = newSalt();
    // audit T-12: with deviceKey, a new device key is mixed into MK from the start (MK' = HKDF(MK ∥ DK)),
    // so a copy of the server's database cannot test password guesses. It is kept on this device and
    // returned to be written down (emergency kit).
    if (opts.deviceKey && !this.deviceKeys) throw new Error("this app cannot keep a device key");
    const dk = opts.deviceKey ? newDeviceKey() : null;
    const plain = await deriveMasterKey(password, salt, kdf);
    let mk: Bytes;
    if (dk) {
      mk = await applyDeviceKey(plain, dk);
      plain.fill(0);
    } else mk = plain;
    const vk = newVaultKey();
    const recovery = newRecoveryCode();
    const r = await this.call<{ email_check?: "sent" | "failed" }>("POST", "/api/register", {
      account_id: accountId,
      email,
      salt: toB64url(salt),
      kdf,
      ak: toB64url(await deriveAuthKey(mk)),
      wrapped_vk: await wrapVaultKey(await deriveKek(mk), vk, accountId),
      recovery_wrapped_vk: await wrapVaultKeyForRecovery(recovery.code, vk, accountId),
      recovery_auth: toB64url(await deriveRecoveryAuthKey(recovery.code)),
      ...(invite ? { invite } : {}),
      ...(ssoTicket ? { sso_ticket: ssoTicket } : {}),
      ...(turnstile ? { turnstile } : {}),
      ...(dk ? { device_key: true } : {}),
    });
    mk.fill(0);
    vk.fill(0);
    // never over another key kept for this email: with EMAIL_VERIFY a taken address also answers 201
    // (nothing was created), and that key belongs to the existing account
    if (dk && !(await this.deviceKeys!.get(email))) await this.deviceKeys!.set(email, dk);
    return { accountId, recoveryCode: recovery.code, ...(r?.email_check ? { emailCheck: r.email_check } : {}), ...(dk ? { deviceKey: dk } : {}) };
  }

  /** prelogin → Argon2id → AK → session; unwraps VK locally with KEK. */
  async login(email: string, password: string, opts: { secondFactor?: SecondFactorHandler; ssoTicket?: string; device?: LoginDevice | null } = {}): Promise<void> {
    const { mk, dk, kdf } = await this.keyFromPassword(email, password);
    const ak = await deriveAuthKey(mk);
    this.token = null;
    const sk = await this.newSessionKeyField();
    let r = await this.timed("login", () =>
      this.call<LoginAnswer>("POST", "/api/login", { email, ak: toB64url(ak), ...(opts.ssoTicket ? { sso_ticket: opts.ssoTicket } : {}), ...sk.field, include: CapClient.FIRST_INCLUDE }),
    );
    // #5584: a registered device finishes the second step with its own signature over this sign-in's challenge.
    // Anything that goes wrong here (no key, the fingerprint refused, the device removed on the server) leaves the
    // second step as it was: the key or the code is asked for.
    const dev = opts.device && r.second_factor?.device_challenge ? opts.device : null;
    // registered on the server and known here: no new key is made for it below, whatever happens to this try
    let registered = false;
    if (r.second_factor && dev) {
      const sf = r.second_factor;
      try {
        const id = await dev.id(email);
        if (id && sf.devices?.includes(id)) {
          registered = true;
          const signature = await dev.sign(email, loginDeviceMessage("sign-in", sf.challenge_id, sf.device_challenge!));
          r = await this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, kind: "device", device_id: id, signature, include: CapClient.FIRST_INCLUDE });
        }
      } catch (e) {
        if (e instanceof ApiError && e.status !== 401) {
          mk.fill(0);
          throw e;
        }
      }
    }
    if (r.second_factor) {
      const sf = r.second_factor;
      if (!opts.secondFactor) {
        mk.fill(0);
        throw new SecondFactorRequired(sf.approve_url, sf.match ?? null);
      }
      // #3354: the server's part of the second step (its requests) is "second"; the rest of the handler's time is
      // the person's (touching the key, typing the code, the phone): "second_wait", kept out of the total
      let serverMs = 0;
      let serverRt = 0;
      const server = async <T>(fn: () => Promise<T>): Promise<T> => {
        const t = CapClient.now();
        const rt = this.roundTrips;
        try {
          return await fn();
        } finally {
          serverMs += CapClient.now() - t;
          serverRt += this.roundTrips - rt;
        }
      };
      // #5584: this device asks to be registered with the answer that passes the second step (a new key, and the
      // proof that it holds it). Not for the poll: that approval was given on another device.
      let enroll: { public_key: string; name: string; signature: string } | null = null;
      if (dev && !registered) {
        try {
          const publicKey = await dev.make(email);
          enroll = { public_key: publicKey, name: dev.name, signature: await dev.sign(email, loginDeviceMessage("enroll", sf.challenge_id, sf.device_challenge!)) };
        } catch {
          enroll = null; // an app without the key store, or the fingerprint refused: the sign-in goes on as before
        }
      }
      const withEnroll = enroll ? { enroll_device: enroll } : {};
      const t2 = CapClient.now();
      const report = (failed: boolean) => {
        if (!this.onStage) return;
        this.stage("second_wait", CapClient.now() - t2 - serverMs, failed ? { failed: 1 } : {});
        this.stage("second", serverMs, { rt: serverRt, ...(failed ? { failed: 1 } : {}) });
      };
      try {
        r = await opts.secondFactor({
          challengeId: sf.challenge_id,
          kinds: sf.kinds ?? ["security_key"],
          options: sf.options ?? {},
          approveUrl: sf.approve_url,
          match: sf.match ?? null,
          finish: (credential) => server(() => this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, credential, ...withEnroll, include: CapClient.FIRST_INCLUDE })),
          finishCode: (kind, code) => server(() => this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, kind, code, ...withEnroll, include: CapClient.FIRST_INCLUDE })),
          worldIdRequest: () => server(() => this.loginWorldIdRequest(sf.challenge_id)),
          finishWorldId: (result) => server(() => this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, kind: "world_id", result, ...withEnroll, include: CapClient.FIRST_INCLUDE })),
          poll: async (signal) => {
            for (;;) {
              if (signal?.aborted) throw new Error("cancelled");
              const res = await server(() => this.call<LoginAnswer & { pending?: boolean }>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, include: CapClient.FIRST_INCLUDE }));
              if (!res.pending) return res;
              await new Promise((ok) => setTimeout(ok, 2000));
            }
          },
        });
      } catch (e) {
        mk.fill(0);
        report(true);
        throw e;
      }
      report(false);
      if (dev && r.device_id) await dev.keep(email, r.device_id).catch(() => {});
    }
    if (r.second_factor_setup && r.token) {
      mk.fill(0);
      this.token = r.token;
      this.sessionKey = r.bound ? sk.pair : null;
      this.learnClock(r.server_time);
      throw new SecondFactorSetupRequired(r.second_factor_setup.kinds ?? ["security_key"]);
    }
    if (!r.token || !r.wrapped_vk || !r.account_id) throw new Error("sign-in was not finished");
    this.token = r.token;
    this.sessionKey = r.bound ? sk.pair : null;
    this.learnClock(r.server_time);
    const vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
    mk.fill(0);
    // #3353: the vault list, first pages and status this answer carried (none from a server before #3352)
    this.keepFirst(r as { first?: unknown });
    await this.openVaults(r.account_id, ak, vk, kdf);
    this.dkInUse = dk;
  }

  // ----- security keys (second step of a master-password sign-in) -----
  /** #5584: the devices registered to sign in with the master password and their fingerprint. */
  async loginDevices(): Promise<LoginDeviceInfo[]> {
    return (await this.call<{ devices: LoginDeviceInfo[] }>("GET", "/api/login-devices")).devices;
  }

  /** #5584: that device is asked for the second step again. */
  async removeLoginDevice(id: string): Promise<void> {
    await this.call("POST", `/api/login-devices/${encodeURIComponent(id)}/remove`);
  }

  async securityKeys(): Promise<SecurityKeyInfo[]> {
    return (await this.call<{ keys: SecurityKeyInfo[] }>("GET", "/api/security-keys")).keys;
  }

  /** Registration options for a new key. Asks for the master password again. */
  async securityKeyOptions(email: string, password: string): Promise<{ challengeId: string; options: Record<string, unknown> }> {
    const ak = await this.authKeyOf(email, password);
    const r = await this.call<{ challenge_id: string; options: Record<string, unknown> }>("POST", "/api/security-keys/options", { ak: toB64url(ak) });
    return { challengeId: r.challenge_id, options: r.options };
  }

  async addSecurityKey(challengeId: string, credential: unknown, name: string): Promise<void> {
    await this.call("POST", "/api/security-keys", { challenge_id: challengeId, credential, name });
  }

  async removeSecurityKey(id: string, email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("POST", `/api/security-keys/${encodeURIComponent(id)}/remove`, { ak: toB64url(ak) });
  }

  /**
   * The approve page (/#approve=<id>): what is signing in (a coarse address and place, the browser and OS),
   * which second steps it takes, the three numbers to pick from, and the options to touch the key with.
   */
  async pendingSignIn(id: string): Promise<{
    ip: string | null; place?: string | null; ua: string | null; created_at: number; expires_at: number;
    kinds?: SecondKind[]; choices?: number[]; options?: Record<string, unknown>;
  }> {
    return this.call("GET", `/api/login/2fa/${encodeURIComponent(id)}`);
  }

  /** match: the number the owner picked (the one the device that started the sign-in shows). */
  async approveSignIn(id: string, credential: unknown, match: number): Promise<void> {
    await this.call("POST", `/api/login/2fa/${encodeURIComponent(id)}/approve`, { credential, match });
  }

  /** The signed World ID request for a pending sign-in (its sign-in page or the approve page). */
  async loginWorldIdRequest(challengeId: string): Promise<WorldIdRequest> {
    return (await this.call<{ request: WorldIdRequest }>("POST", "/api/login/2fa/world-id", { challenge_id: challengeId })).request;
  }

  /** Approves with World ID (the result of IDKit for loginWorldIdRequest(id)). */
  async approveSignInWorldId(id: string, result: unknown, match: number): Promise<void> {
    await this.call("POST", `/api/login/2fa/${encodeURIComponent(id)}/approve`, { kind: "world_id", result, match });
  }

  // ----- World ID (#568): one more second step, only next to a security key -----
  async worldId(): Promise<{ available: boolean; enabled: boolean; kind: string | null; enabled_at: number | null }> {
    return this.call("GET", "/api/world-id");
  }

  /** Turning World ID on, step 1: master password again; the account must have a security key. */
  async worldIdOptions(email: string, password: string): Promise<{ challengeId: string; request: WorldIdRequest }> {
    const ak = await this.authKeyOf(email, password);
    const r = await this.call<{ challenge_id: string; request: WorldIdRequest }>("POST", "/api/world-id/options", { ak: toB64url(ak) });
    return { challengeId: r.challenge_id, request: r.request };
  }

  /** Step 2: the IDKit result for that request. */
  async enableWorldId(challengeId: string, result: unknown): Promise<{ kind: string }> {
    return this.call("POST", "/api/world-id", { challenge_id: challengeId, result });
  }

  async disableWorldId(email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("POST", "/api/world-id/remove", { ak: toB64url(ak) });
  }

  /** Approves with a code from the authenticator app or a backup code instead of the key. */
  async approveSignInCode(id: string, kind: "totp" | "backup", code: string, match: number): Promise<void> {
    await this.call("POST", `/api/login/2fa/${encodeURIComponent(id)}/approve`, { kind, code, match });
  }

  // ----- authenticator app (TOTP) and backup codes (more second steps) -----
  async secondFactors(): Promise<SecondFactorStatus> {
    return this.call<SecondFactorStatus>("GET", "/api/second-factor");
  }

  /** A new secret for the authenticator app (master password again). Off until enableTotp() gets a code from the app. */
  async setupTotp(email: string, password: string): Promise<{ secret: string; otpauth: string }> {
    const ak = await this.authKeyOf(email, password);
    return this.call("POST", "/api/totp/setup", { ak: toB64url(ak) });
  }

  /** Turns the app on with its first code. Returns the 10 backup codes (shown once). */
  async enableTotp(code: string): Promise<string[]> {
    return (await this.call<{ backup_codes: string[] }>("POST", "/api/totp/enable", { code })).backup_codes;
  }

  async removeTotp(email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("POST", "/api/totp/remove", { ak: toB64url(ak) });
  }

  /** 10 new backup codes; the old ones stop working. */
  async newBackupCodes(email: string, password: string): Promise<string[]> {
    const ak = await this.authKeyOf(email, password);
    return (await this.call<{ backup_codes: string[] }>("POST", "/api/backup-codes", { ak: toB64url(ak) })).backup_codes;
  }

  private async authKeyOf(email: string, password: string): Promise<Bytes> {
    const { mk } = await this.keyFromPassword(email, password);
    const ak = await deriveAuthKey(mk);
    mk.fill(0);
    return ak;
  }

  /**
   * With an existing session token: re-derive keys from the password without a new login. With renewOnUnlock
   * (ASVS V7.2.4, #1476) the password is also proven to the server, which answers with a new token and ends
   * the old one; a server without /api/session/renew (404) keeps the old token.
   */
  async unlock(email: string, password: string): Promise<void> {
    const { mk, dk, kdf } = await this.keyFromPassword(email, password);
    const ak = await deriveAuthKey(mk);
    let vk: Bytes;
    let accountId: string;
    if (this.renewOnUnlock) {
      // #3353 (設計 D5): the renewal comes first and carries the account (wrapped VK), the vault list and the
      // first pages: prelogin + renew are the round trips. A wrong password is now refused by the server (403,
      // counted like a sign-in) instead of failing here first: it reads as before ("decryption failed").
      let acct: AccountAnswer | null;
      try {
        await this.timed("renew", () => this.renewSession(ak));
        acct = this.first?.status ?? null;
        if (!acct) acct = await this.timed("account", () => this.call<AccountAnswer>("GET", "/api/account"));
        if (acct.key_only || !acct.wrapped_vk) throw new KeyOnlyRequired();
        vk = await unwrapVaultKey(await deriveKek(mk), acct.wrapped_vk, acct.account_id);
        accountId = acct.account_id;
      } catch (e) {
        ak.fill(0);
        this.first = null;
        if (e instanceof ApiError && e.status === 403 && e.body.error === "invalid credentials") throw new Error("decryption failed");
        throw e;
      } finally {
        mk.fill(0);
      }
    } else {
      try {
        const r = await this.timed("account", () => this.call<AccountAnswer>("GET", "/api/account"));
        // #1656: no password-wrapped VK to open
        if (r.key_only || !r.wrapped_vk) throw new KeyOnlyRequired();
        // a wrong password fails here ("decryption failed"), before anything is sent with it
        vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
        accountId = r.account_id;
      } finally {
        mk.fill(0);
      }
    }
    await this.openVaults(accountId, ak, vk, kdf);
    this.dkInUse = dk;
  }

  // ---------- phone approval for the local MCP (#2697, approve.ts) ----------

  /** The computer: put a signed request on the server for the owner's phone. */
  createApproval(request: ApprovalRequest): Promise<{ id: string; expires_at: number }> {
    return this.call("POST", "/api/approvals", { request });
  }

  /** The computer: the state of its request; an answer is handed out once, then the request is gone. */
  approvalStatus(id: string): Promise<{ status: "pending" | "approved" | "denied" | "expired"; answer?: ApprovalAnswer }> {
    return this.call("GET", `/api/approvals/${encodeURIComponent(id)}`);
  }

  /** The computer: take a request back (lock, or approved on the local page instead). */
  async cancelApproval(id: string): Promise<void> {
    await this.call("DELETE", `/api/approvals/${encodeURIComponent(id)}`).catch(() => {});
  }

  /** The phone: requests waiting for this account, with their signatures checked (bad ones are left out). */
  async pendingApprovals(): Promise<PendingApproval[]> {
    const r = await this.call<{ approvals: { id: string; created_at: number; expires_at: number; request: ApprovalRequest }[] }>("GET", "/api/approvals");
    const out: PendingApproval[] = [];
    for (const a of r.approvals ?? []) {
      if (!(await verifyApprovalRequest(a.request))) continue;
      out.push({ ...a, code: await approvalCode(a.request), device_id: await deviceFingerprint(a.request.id_pub) });
    }
    return out;
  }

  /** The phone: approve or deny. Approving needs this vault open here; the master password is not asked. */
  async answerApproval(a: Pick<PendingApproval, "id" | "request">, approve: boolean): Promise<void> {
    let answer: ApprovalAnswer = { approve: false };
    if (approve) {
      const k = this.need();
      if (this.service) throw new Error("a service account cannot approve");
      if (!(await verifyApprovalRequest(a.request))) throw new Error("the request's signature is not valid");
      answer = a.request.detail.kind === "unlock"
        ? await sealUnlockAnswer(a.id, a.request, { account_id: k.accountId, vk: k.vk, kdf: k.kdf })
        : await fillAnswer(a.id, a.request, k.vk);
    }
    await this.call("POST", `/api/approvals/${encodeURIComponent(a.id)}/answer`, { answer });
  }

  /** #2704: the server's public VAPID key for Web Push (null: the server sends no notifications) */
  async pushKey(): Promise<string | null> {
    return (await this.call<{ key: string | null }>("GET", "/api/push/key")).key ?? null;
  }

  /** #2704: tell the server this browser's push subscription (PushSubscription.toJSON()) */
  async pushSubscribe(sub: { endpoint: string; keys: { p256dh: string; auth: string } }): Promise<void> {
    await this.call("POST", "/api/push/subscribe", { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } });
  }

  async pushUnsubscribe(endpoint: string): Promise<void> {
    await this.call("POST", "/api/push/unsubscribe", { endpoint });
  }

  /** #3646: whether the server sends notifications to the Android app (FCM) */
  async pushAppOn(): Promise<boolean> {
    return !!(await this.call<{ on?: boolean }>("GET", "/api/push/app")).on;
  }

  /** #3646: the app's FCM token and its own key and auth secret (the payload is encrypted to them) */
  async pushAppSubscribe(sub: { token: string; keys: { p256dh: string; auth: string } }): Promise<void> {
    await this.call("POST", "/api/push/app/subscribe", { token: sub.token, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } });
  }

  async pushAppUnsubscribe(token: string): Promise<void> {
    await this.call("POST", "/api/push/app/unsubscribe", { token });
  }

  /**
   * The computer: open the vaults with the keys a phone sealed to it (approve.ts openUnlockAnswer), without the
   * master password. The account must be this session's; a wrong vault key fails when the account keys open.
   */
  async unlockWithApproval(keys: ApprovalKeys): Promise<void> {
    const r = await this.call<{ account_id: string }>("GET", "/api/account");
    if (r.account_id !== keys.account_id) throw new Error("the approval is for another account");
    if (!isKdfAcceptable(keys.kdf)) throw new Error("the approval's KDF parameters are below the minimum: refused");
    await this.openVaults(keys.account_id, null, new Uint8Array(keys.vk), keys.kdf);
  }

  /** The computer: whether a fill answer was made with this vault's key. */
  async checkApprovalTag(id: string, request: ApprovalRequest, answer: ApprovalAnswer): Promise<boolean> {
    return checkFillAnswer(id, request, this.need().vk, answer);
  }

  /**
   * True (default): unlock() renews the session token. The command line and the local MCP turn it off: they
   * share one session kept in the OS credential store, and each command's unlock is a local decryption of it.
   */
  renewOnUnlock = true;

  /** A new token for this session with the AK (POST /api/session/renew); the old token stops working. */
  private async renewSession(ak: Bytes): Promise<void> {
    let r: { token?: string; server_time?: number; first?: unknown };
    this.first = null;
    try {
      // #3353: asks the renewal to carry what the unlock reads next (a server before #3352 ignores it)
      r = await this.call("POST", "/api/session/renew", { ak: toB64url(ak), include: CapClient.FIRST_INCLUDE });
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return; // an older server
      throw e;
    }
    if (typeof r.token !== "string") throw new Error("session renewal was not finished");
    this.token = r.token;
    this.learnClock(r.server_time);
    this.keepFirst(r);
  }

  private need(): Keys {
    if (!this.keys) throw new Error("vault is locked");
    return this.keys;
  }

  async logout(): Promise<void> {
    // The keys leave memory even when the server cannot be reached.
    try {
      if (this.token) await this.call("POST", "/api/logout", {});
    } finally {
      this.token = null;
      this.sessionKey = null;
      this.lock();
    }
  }

  /**
   * Changed rows of every vault since the given cursors, decrypted. Tombstones
   * have body = null. A number is the personal vault's cursor (before v0.6);
   * `cursor` in the result is the personal vault's, `cursors` covers all.
   */
  async sync<T = ItemBody>(
    since: number | SyncCursors = {},
  ): Promise<{ items: VaultItem<T>[]; cursor: number; cursors: SyncCursors; unreadable: { vault_id: string; id: string }[] }> {
    if (!this.onStage) return this.syncNow<T>(since);
    this.decryptMs = 0;
    const r = await this.timed("sync", () => this.syncNow<T>(since), (r) => ({ vaults: this.keys?.vaults.size ?? 0, items: magnitude(r.items.length) }));
    this.stage("decrypt", this.decryptMs, { items: magnitude(r.items.length) });
    return r;
  }

  /** Time spent decrypting items in the running sync (for onStage's "decrypt"). */
  private decryptMs = 0;

  /** Decrypts one synced row, adding its time to decryptMs when onStage is set. */
  private async decryptRow<T>(key: Bytes, id: string, revision: number, row: { wrapped_ik: string; body: string }): Promise<T> {
    if (!this.onStage) return decryptItem<T>(key, id, revision, row);
    const t = CapClient.now();
    try {
      return await decryptItem<T>(key, id, revision, row);
    } finally {
      this.decryptMs += CapClient.now() - t;
    }
  }

  private async syncNow<T = ItemBody>(
    since: number | SyncCursors = {},
  ): Promise<{ items: VaultItem<T>[]; cursor: number; cursors: SyncCursors; unreadable: { vault_id: string; id: string }[] }> {
    const k = this.need();
    if (this.offline) return this.syncOffline<T>(k, this.offline);
    const start: SyncCursors = typeof since === "number" ? { [k.accountId]: since } : since;
    const items: VaultItem<T>[] = [];
    const cursors: SyncCursors = {};
    // One row that does not decrypt (damaged, or written under a key this device no longer has)
    // must not hide every other item: it is left out and reported by id.
    const unreadable: { vault_id: string; id: string }[] = [];
    // #3652: the vaults are read side by side (SYNC_POOL at a time) instead of one after another: a reload with 3 vaults
    // waited for 3 reads in a row. Each vault keeps its own cursor, checks and copy, as before; the result is put
    // together in the vaults' order, so it is the same as the one-by-one read
    const one = async (v: VaultEntry) => {
      const items: VaultItem<T>[] = [];
      const unreadable: { vault_id: string; id: string }[] = [];
        let cursor = start[v.id] ?? 0;
        // ciphertext rows kept for an offline copy (emergency vaults are never kept)
        const keep = v.kind === "emergency" ? null : cursor === 0 ? new Map<string, OfflineRow>() : this.rowsComplete.has(v.id) ? this.rows.get(v.id)! : null;
        // live (id → revision) of the whole vault, when it can be known: from the start, or on top of
        // what this client already had at or after `cursor` (rows come back as they are now, so applying
        // one that was already counted changes nothing)
        const known = this.heads.get(v.id);
        const revs = cursor === 0 ? new Map<string, number>() : known && known.cursor >= cursor ? new Map(known.revs) : null;
        let manifest: unknown = null;
        // the roster is tracked only while this read covers the whole vault (the same rule as `revs`)
        const roster = revs ? (cursor === 0 ? null : (this.rosters.get(v.id) ?? null)) : null;
        let rosterSeen = roster;
        // what this device knew before asking: the reply is judged against this, not against a read that finished meanwhile (#2030)
        const base = await this.manifestBase(v.id);
        // #3353: a read from cursor 0 starts with the page the sign-in's answer carried (the same checks follow)
        let given = cursor === 0 ? this.takeFirstPage(v.id) : null;
        for (;;) {
          const r = given ?? (await this.call<SyncPage>("GET", `/api/sync?since=${cursor}&vault=${encodeURIComponent(v.id)}&trash=1`));
          given = null;
          manifest = r.manifest ?? null;
          for (const it of r.items) {
            if (it.deleted) revs?.delete(it.id);
            else revs?.set(it.id, it.revision);
            if (it.id === ROSTER_ID && v.kind === "shared") {
              // 監査 T-60: the roster is kept for the member list and never listed as an item
              rosterSeen = await this.readRosterRow(v, it);
              if (it.deleted || !it.wrapped_ik || !it.body) keep?.delete(it.id);
              else keep?.set(it.id, { id: it.id, revision: it.revision, wrapped_ik: it.wrapped_ik, body: it.body, updated_at: it.updated_at });
              continue;
            }
            let body: T | null = null;
            if (it.trashed && !it.deleted && it.wrapped_ik && it.body) {
              // in the trash: decrypted for the trash list, never kept in the offline copy
              keep?.delete(it.id);
              try {
                body = await this.decryptRow<T>(v.key, it.id, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body });
              } catch {
                body = null;
              }
              items.push({ vault_id: v.id, id: it.id, revision: it.revision, deleted: true, updated_at: it.updated_at, body, trashed: true, trashed_at: it.trashed_at ?? it.updated_at });
              continue;
            }
            if (!it.deleted && it.wrapped_ik && it.body) {
              try {
                body = await this.decryptRow<T>(v.key, it.id, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body });
              } catch {
                unreadable.push({ vault_id: v.id, id: it.id });
                keep?.delete(it.id);
                continue;
              }
              keep?.set(it.id, { id: it.id, revision: it.revision, wrapped_ik: it.wrapped_ik, body: it.body, updated_at: it.updated_at });
            } else keep?.delete(it.id);
            items.push({ vault_id: v.id, id: it.id, revision: it.revision, deleted: it.deleted, updated_at: it.updated_at, body });
          }
          // a server that says "more" without moving the cursor would loop forever
          if (r.has_more && r.cursor <= cursor) throw new Error("sync did not advance");
          cursor = r.cursor;
          if (!r.has_more) break;
        }
        cursors[v.id] = cursor;
        await this.checkManifest(v, cursor, manifest, revs, base);
        // a read that overlapped a newer one (or this device's own write) must not move what is known back
        const newer = (this.heads.get(v.id)?.cursor ?? -1) > cursor;
        if (revs && this.keys === k && !newer) {
          this.heads.set(v.id, { cursor, revs });
          if (rosterSeen) this.rosters.set(v.id, rosterSeen);
          else this.rosters.delete(v.id);
        }
        // stored only after the whole vault went through: a half-read vault is never kept
        if (keep && this.keys === k && !((this.rowsComplete.get(v.id) ?? -1) > cursor)) {
          this.rows.set(v.id, keep);
          this.rowsComplete.set(v.id, cursor);
        }
      return { items, unreadable };
    };
    for (const p of await inPool([...k.vaults.values()], SYNC_POOL, one)) {
      items.push(...p.items);
      unreadable.push(...p.unreadable);
    }
    return { items, cursor: cursors[k.accountId] ?? 0, cursors, unreadable };
  }

  /** sync() on an open offline copy: every kept row, decrypted; no network. */
  private async syncOffline<T>(
    k: Keys,
    snap: OfflineSnapshot,
  ): Promise<{ items: VaultItem<T>[]; cursor: number; cursors: SyncCursors; unreadable: { vault_id: string; id: string }[] }> {
    const items: VaultItem<T>[] = [];
    const unreadable: { vault_id: string; id: string }[] = [];
    const cursors: SyncCursors = {};
    for (const v of k.vaults.values()) {
      // the rows of the copy, with the changes made offline on top
      const rows = new Map((snap.rows[v.id] ?? []).map((r) => [r.id, r]));
      for (const p of this.pending) {
        if (p.vault_id !== v.id) continue;
        if (p.op === "delete") rows.delete(p.id);
        else rows.set(p.id, { id: p.id, revision: p.rev!, wrapped_ik: p.wrapped_ik!, body: p.body!, updated_at: p.at });
      }
      for (const it of rows.values()) {
        if (it.id === ROSTER_ID) continue;
        try {
          const body = await decryptItem<T>(v.key, it.id, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body });
          items.push({ vault_id: v.id, id: it.id, revision: it.revision, deleted: false, updated_at: it.updated_at, body });
        } catch {
          unreadable.push({ vault_id: v.id, id: it.id });
        }
      }
      cursors[v.id] = snap.cursors?.[v.id] ?? 0;
    }
    return { items, cursor: cursors[k.accountId] ?? 0, cursors, unreadable };
  }

  /**
   * Create (currentRevision = 0) or update an item in a vault (default: the
   * personal vault). The server rejects a stale revision with 409; the new
   * ciphertext is bound to currentRevision + 1.
   */
  async putItem(id: string, currentRevision: number, body: unknown, vaultId?: string): Promise<number> {
    if (this.rollback) throw this.rollback;
    if (this.offline) return this.changeOffline("put", id, currentRevision, body, vaultId);
    for (let attempt = 0; ; attempt++) {
      const v = this.vaultKey(vaultId);
      const enc = await encryptItem(v.key, id, currentRevision + 1, body);
      // The key generation the IK is wrapped under: after a rotation the server refuses the old one.
      const gen = v.keyGen ? `&key_gen=${v.keyGen}` : "";
      try {
        const r = await this.call<{ revision: number; seq?: number }>("PUT", `/api/items/${encodeURIComponent(id)}?vault=${encodeURIComponent(v.id)}${gen}`, enc, {
          "if-match": String(currentRevision),
        });
        await this.updateManifest(v.id, { id, revision: r.revision, seq: r.seq });
        return r.revision;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /**
   * Encrypts a file on this device and stores the ciphertext for item `itemId`.
   * Returns the ref to put into the item body (`attachments: [...]`) — the
   * server only links the file to the item, so save the item afterwards.
   * Cloud edition: a paid plan is needed, and beyond the files included in the
   * base fee each extra file is charged monthly; the server answers 402
   * "attachment charge" until `acceptCharge` is true.
   */
  async uploadAttachment(
    itemId: string,
    data: Uint8Array,
    name: string,
    type?: string,
    vaultId?: string,
    opts: { acceptCharge?: boolean } = {},
  ): Promise<AttachmentRef> {
    const v = this.vaultKey(vaultId);
    const { ref, blob } = await encryptFile(data, name, type);
    const h: Record<string, string> = { "content-type": "application/octet-stream" };
    if (this.token) h["authorization"] = `Bearer ${this.token}`;
    if (opts.acceptCharge) h["x-cap-accept-charge"] = "1";
    const upUrl = `${this.baseUrl}/api/attachments/${ref.id}?vault=${encodeURIComponent(v.id)}&item=${encodeURIComponent(itemId)}`;
    await this.prove(h, "PUT", upUrl, blob);
    let res = await this.fetch(upUrl, { method: "PUT", headers: h, body: blob });
    if (await this.skewed(res)) {
      await this.prove(h, "PUT", upUrl, blob);
      res = await this.fetch(upUrl, { method: "PUT", headers: h, body: blob });
    }
    if (!res.ok) {
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      throw new ApiError(res.status, d.error ?? res.statusText);
    }
    return ref;
  }

  /** Downloads and decrypts one attachment of an item. */
  async downloadAttachment(ref: Pick<AttachmentRef, "id" | "key">, vaultId?: string): Promise<Uint8Array> {
    const v = this.vaultKey(vaultId);
    const h: Record<string, string> = {};
    if (this.token) h["authorization"] = `Bearer ${this.token}`;
    const downUrl = `${this.baseUrl}/api/attachments/${ref.id}?vault=${encodeURIComponent(v.id)}`;
    await this.prove(h, "GET", downUrl, undefined);
    let res = await this.fetch(downUrl, { headers: h });
    if (await this.skewed(res)) {
      await this.prove(h, "GET", downUrl, undefined);
      res = await this.fetch(downUrl, { headers: h });
    }
    if (!res.ok) {
      const d = (await res.json().catch(() => ({}))) as { error?: string };
      throw new ApiError(res.status, d.error ?? res.statusText);
    }
    return decryptFile(ref, new Uint8Array(await res.arrayBuffer()));
  }

  /** Removes one attachment (call it when the item no longer lists it). Deleting the item removes all of them. */
  async deleteAttachment(id: string, vaultId?: string): Promise<void> {
    const v = this.vaultKey(vaultId);
    await this.call("DELETE", `/api/attachments/${id}?vault=${encodeURIComponent(v.id)}`);
  }

  /**
   * 監査 T-09: the item's earlier versions (newest first, up to 10, kept 30 days), decrypted here.
   * A version that does not open is left out. To go back to one, write its body with putItem
   * (it becomes the newest version; the one it replaces is kept in the history too).
   */
  async itemHistory<T = ItemBody>(id: string, vaultId?: string): Promise<{ revision: number; savedAt: number; body: T }[]> {
    if (this.offline) throw new Error("the history needs a connection");
    const v = this.vaultKey(vaultId);
    const r = await this.call<{ versions: { revision: number; wrapped_ik: string; body: string; saved_at: number }[] }>(
      "GET",
      `/api/items/${encodeURIComponent(id)}/history?vault=${encodeURIComponent(v.id)}`,
    );
    const out: { revision: number; savedAt: number; body: T }[] = [];
    for (const x of r.versions) {
      try {
        out.push({ revision: x.revision, savedAt: x.saved_at, body: await decryptItem<T>(v.key, id, x.revision, { wrapped_ik: x.wrapped_ik, body: x.body }) });
      } catch {
        /* not ours to read (or tampered with): skip */
      }
    }
    return out;
  }

  /**
   * v0.29: moves an item to the trash (restorable for 30 days). The body is
   * encrypted again for the next revision (each body is bound to its revision),
   * so pass the item's current body. In an offline copy there is no trash: the
   * change is kept as an ordinary delete.
   */
  async trashItem(id: string, currentRevision: number, body: unknown, vaultId?: string): Promise<number> {
    if (this.offline) return this.changeOffline("delete", id, currentRevision, null, vaultId);
    return this.moveTrash("trash", id, currentRevision, body, vaultId);
  }

  /** v0.29: takes an item out of the trash (pass its body, as for trashItem). */
  async restoreItem(id: string, currentRevision: number, body: unknown, vaultId?: string): Promise<number> {
    if (this.offline) throw new Error("the trash needs a connection");
    return this.moveTrash("restore", id, currentRevision, body, vaultId);
  }

  private async moveTrash(to: "trash" | "restore", id: string, currentRevision: number, body: unknown, vaultId?: string): Promise<number> {
    if (this.rollback) throw this.rollback;
    for (let attempt = 0; ; attempt++) {
      const v = this.vaultKey(vaultId);
      const enc = await encryptItem(v.key, id, currentRevision + 1, body);
      const gen = v.keyGen ? `&key_gen=${v.keyGen}` : "";
      try {
        const r = await this.call<{ revision: number; seq?: number }>("POST", `/api/items/${encodeURIComponent(id)}/${to}?vault=${encodeURIComponent(v.id)}${gen}`, enc, {
          "if-match": String(currentRevision),
        });
        await this.updateManifest(v.id, { id, revision: r.revision, seq: r.seq });
        return r.revision;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /**
   * Deletes for good. Since 監査 T-09 the server deletes only an item in the trash; an item that is not
   * there yet is moved to the trash first (its body is read back to encrypt it for the next revision),
   * then deleted.
   */
  async deleteItem(id: string, currentRevision: number, vaultId?: string): Promise<number> {
    if (this.offline) return this.changeOffline("delete", id, currentRevision, null, vaultId);
    try {
      return await this.deleteFromTrash(id, currentRevision, vaultId);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409 && e.body.error === "trash first")) throw e;
      const v = this.vaultKey(vaultId);
      const it = (await this.sync()).items.find((i) => i.id === id && i.vault_id === v.id);
      // changed meanwhile (or unreadable): the caller sees the conflict, as before
      if (!it || it.deleted || it.revision !== currentRevision || it.body == null) throw new ApiError(409, "revision mismatch", { revision: it?.revision ?? 0 });
      const rev = await this.moveTrash("trash", id, currentRevision, it.body, vaultId);
      return this.deleteFromTrash(id, rev, vaultId);
    }
  }

  private async deleteFromTrash(id: string, currentRevision: number, vaultId?: string): Promise<number> {
    if (this.rollback) throw this.rollback;
    const v = this.vaultKey(vaultId);
    const r = await this.call<{ revision: number; seq?: number }>("DELETE", `/api/items/${encodeURIComponent(id)}?vault=${encodeURIComponent(v.id)}`, undefined, {
      "if-match": String(currentRevision),
    });
    await this.updateManifest(v.id, { id, revision: null, seq: r.seq });
    return r.revision;
  }

  // ---------- vault manifest (監査 T-10, see manifest.ts) ----------

  /**
   * Checks the manifest the server sent with a vault's last sync page against
   * what this device saw: throws RollbackDetected when the server serves an
   * older or incomplete copy than one its members signed.
   */
  private async checkManifest(v: VaultEntry, cursor: number, m: unknown, revs: Map<string, number> | null, base: ManifestBase): Promise<void> {
    // judged against what this client knew before the request went out: another read or this device's own write may
    // have moved heads / manifestSeqs forward while the reply was on its way, and a reply older than that is not a rollback (#2030)
    // this client already had rows up to a later seq
    if (base.cursor > cursor) throw this.rolledBack(v.id, "seq");
    const seen = base.seen;
    if (m == null) {
      // no manifest yet (a vault no new client wrote to, or an older server): fine until one was seen
      if (seen > 0) throw this.rolledBack(v.id, "missing");
      return;
    }
    if (!isManifest(m)) throw this.rolledBack(v.id, "mac");
    if (m.key_gen !== (v.keyGen ?? 0)) {
      // A personal vault's key changes only with a recovery (audit T-11), which signs anew. A shared vault's key was rotated and the member who did
      // it has not signed under the new key yet (or this device has not reloaded it): nothing to check.
      if (v.kind !== "shared") throw this.rolledBack(v.id, "mac");
      return;
    }
    if (!(await verifyManifest(v.key, v.id, m))) throw this.rolledBack(v.id, "mac");
    if (m.seq < seen) throw this.rolledBack(v.id, "seq");
    // it signs changes the server did not send, or rows that are not the ones it signed
    if (m.seq > cursor) throw this.rolledBack(v.id, "items");
    if (m.seq === cursor && revs && (await itemsHash(revs)) !== m.hash) throw this.rolledBack(v.id, "items");
    // m.seq < cursor: written after the manifest (another device mid-write, an older client, the trash purge)
    if (!((this.verified.get(v.id)?.cursor ?? -1) > cursor)) this.verified.set(v.id, { manifest: { ...m }, cursor });
    if (m.seq > ((await this.manifestSeqs.get(v.id)) ?? 0)) await this.manifestSeqs.set(v.id, m.seq);
  }

  /** The cursor and signed seq this device knew for a vault, taken before a read goes out (see checkManifest). */
  private async manifestBase(vaultId: string): Promise<ManifestBase> {
    return { cursor: this.heads.get(vaultId)?.cursor ?? -1, seen: (await this.manifestSeqs.get(vaultId)) ?? 0 };
  }

  /** Remembers a rollback for this session (writes stop until lock) and returns it to throw. */
  private rolledBack(vaultId: string, reason: RollbackReason): RollbackDetected {
    const e = new RollbackDetected(vaultId, reason);
    if (this.keys) this.rollback ??= e;
    return e;
  }

  /** Brings a vault's (id → revision) list up to the server's latest seq, checking the manifest on the way. */
  private async pullHeads(v: VaultEntry): Promise<Head> {
    const k = this.keys;
    const known = this.heads.get(v.id);
    let cursor = known?.cursor ?? 0;
    const revs = new Map(known?.revs ?? []);
    let roster = known ? (this.rosters.get(v.id) ?? null) : null;
    let manifest: unknown = null;
    const base = await this.manifestBase(v.id);
    for (;;) {
      const r = await this.call<{
        cursor: number;
        has_more: boolean;
        manifest?: unknown;
        items: { id: string; revision: number; deleted: boolean; wrapped_ik?: string | null; body?: string | null; trashed?: boolean }[];
      }>(
        "GET",
        `/api/sync?since=${cursor}&vault=${encodeURIComponent(v.id)}&trash=1`,
      );
      manifest = r.manifest ?? null;
      for (const it of r.items) {
        if (it.deleted) revs.delete(it.id);
        else revs.set(it.id, it.revision);
        if (it.id === ROSTER_ID && v.kind === "shared") roster = await this.readRosterRow(v, it);
      }
      if (r.has_more && r.cursor <= cursor) throw new Error("sync did not advance");
      cursor = r.cursor;
      if (!r.has_more) break;
    }
    await this.checkManifest(v, cursor, manifest, revs, base);
    const head = { cursor, revs };
    if (this.keys === k && !((this.heads.get(v.id)?.cursor ?? -1) > cursor)) {
      this.heads.set(v.id, head);
      if (roster) this.rosters.set(v.id, roster);
      else this.rosters.delete(v.id);
    }
    return head;
  }

  /**
   * After a write: signs the vault as it now is and stores the manifest. Best effort — the write
   * already went through: a race with another device's write is retried, an older server (404) is
   * left alone, and the next write catches up. A rollback found while catching up is thrown, so a
   * client never signs over an older copy.
   */
  private async updateManifest(
    vaultId: string,
    change?: { id: string; revision: number | null; seq?: number } | { id: string; revision: number | null; seq?: number }[],
  ): Promise<void> {
    const changes = change === undefined ? [] : Array.isArray(change) ? change : [change];
    const k = this.keys;
    const v = k?.vaults.get(vaultId);
    if (!k || !v || v.role === "read" || v.kind === "emergency") return;
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        const known = this.heads.get(vaultId);
        let head: Head;
        if (attempt === 0 && known && changes.length && changes.every((ch, i) => ch.seq === known.cursor + 1 + i)) {
          // nobody else wrote in between: the list is the known one plus these changes (seqs in a row)
          const revs = new Map(known.revs);
          for (const ch of changes) {
            if (ch.revision === null) revs.delete(ch.id);
            else revs.set(ch.id, ch.revision);
          }
          head = { cursor: known.cursor + changes.length, revs };
          if (this.keys === k) this.heads.set(vaultId, head);
        } else head = await this.pullHeads(v);
        const m = await signManifest(v.key, vaultId, v.keyGen ?? 0, head.cursor, await itemsHash(head.revs));
        try {
          await this.call("PUT", `/api/manifest?vault=${encodeURIComponent(vaultId)}`, m);
        } catch (e) {
          if (e instanceof ApiError && e.status === 409) continue; // another write came first: catch up and sign again
          throw e;
        }
        if (head.cursor > ((await this.manifestSeqs.get(vaultId)) ?? 0)) await this.manifestSeqs.set(vaultId, head.cursor);
        return;
      }
    } catch (e) {
      if (e instanceof RollbackDetected) throw e;
    }
  }

  /**
   * #2321: creates many items (new ids) in one vault with as few requests as the server's limits allow, then signs
   * the vault manifest once. Offline, or on a server without /api/items/batch (404), it falls back to putItem.
   */
  private async putNewItems(bodies: unknown[], vaultId: string): Promise<void> {
    if (this.rollback) throw this.rollback;
    if (this.offline) {
      for (const b of bodies) await this.changeOffline("put", newId(), 0, b, vaultId);
      return;
    }
    for (let attempt = 0; ; attempt++) {
      const v = this.vaultKey(vaultId);
      const gen = v.keyGen ? `&key_gen=${v.keyGen}` : "";
      const enc: { id: string; wrapped_ik: string; body: string; i: number }[] = [];
      for (const [i, b] of bodies.entries()) {
        const id = newId();
        enc.push({ id, i, ...(await encryptItem(v.key, id, 1, b)) });
      }
      // split by size: the server takes IMPORT_BATCH_BYTES of ciphertext per request
      const groups: (typeof enc)[] = [];
      let size = Infinity;
      for (const e of enc) {
        const n = e.body.length + e.wrapped_ik.length;
        if (size + n > IMPORT_BATCH_BYTES) {
          groups.push([]);
          size = 0;
        }
        groups[groups.length - 1]!.push(e);
        size += n;
      }
      let sent = 0;
      try {
        for (const g of groups) {
          const r = await this.call<{ items: { id: string; seq: number | null }[] }>(
            "POST",
            `/api/items/batch?vault=${encodeURIComponent(v.id)}${gen}`,
            { items: g.map(({ id, wrapped_ik, body }) => ({ id, wrapped_ik, body })) },
          );
          sent++;
          const ok = r.items.filter((x): x is { id: string; seq: number } => x.seq !== null);
          if (ok.length) await this.updateManifest(v.id, ok.map((x) => ({ id: x.id, revision: 1, seq: x.seq })));
          // an id already taken (practically never with random ids): that one goes the ordinary way
          for (const [j, x] of r.items.entries()) if (x.seq === null) await this.putItem(newId(), 0, bodies[g[j]!.i], vaultId);
        }
        return;
      } catch (e) {
        if (e instanceof ApiError && e.status === 404 && sent === 0) {
          // a server before #2321
          for (const g of groups) for (const x of g) await this.putItem(newId(), 0, bodies[x.i], vaultId);
          return;
        }
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
        // groups already in are not sent again
        bodies = groups.slice(sent).flat().map((x) => bodies[x.i]);
      }
    }
  }

  /**
   * Checks the master password again on this device (for export and other
   * sensitive steps): derives KEK and unwraps the account's wrapped VK. Nothing
   * derived from the password is sent; the server only answers prelogin and
   * GET /api/account as usual.
   */
  async verifyMasterPassword(email: string, password: string): Promise<boolean> {
    const k = this.need();
    try {
      const { mk } = await this.keyFromPassword(email, password);
      const r = await this.call<{ account_id: string; wrapped_vk: string }>("GET", "/api/account");
      const vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
      mk.fill(0);
      const same = r.account_id === k.accountId && vk.length === k.vk.length && vk.every((b, i) => b === k.vk[i]);
      vk.fill(0);
      return same;
    } catch (e) {
      if (e instanceof Error && e.message === "decryption failed") return false;
      throw e;
    }
  }

  /**
   * #5431: an open vault that holds no authentication key (a session kept on its device comes back without it,
   * quicklock.ts; a passkey unlock never had one) gets it from the master password typed again, so the master
   * password and the device key can be changed without locking the vault first. Checked on this device like
   * verifyMasterPassword: nothing derived from the password is sent. false: not the master password (nothing
   * changes). An account that opens only with a security key throws KeyOnlyRequired.
   */
  async passwordAgain(email: string, password: string): Promise<boolean> {
    const k = this.need();
    const { mk, dk } = await this.keyFromPassword(email, password);
    try {
      const r = await this.call<AccountAnswer>("GET", "/api/account");
      if (r.key_only || !r.wrapped_vk) throw new KeyOnlyRequired();
      let vk: Bytes;
      try {
        vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
      } catch (e) {
        if (e instanceof Error && e.message === "decryption failed") return false;
        throw e;
      }
      const same = r.account_id === k.accountId && vk.length === k.vk.length && vk.every((b, i) => b === k.vk[i]);
      vk.fill(0);
      // locked, or opened again, while the password was being checked: that vault is not this one
      if (!same || this.keys !== k) return false;
      const ak = await deriveAuthKey(mk);
      k.ak?.fill(0);
      this.keys = { ...k, ak };
      // the device key this password was checked with is the one a change must keep
      this.dkInUse = dk;
      return true;
    } finally {
      mk.fill(0);
    }
  }

  /**
   * Every live item of every vault, decrypted, for an export. Requires the
   * master password again (verified on this device, see verifyMasterPassword).
   */
  async exportItems(email: string, masterPassword: string): Promise<ExportItem[]> {
    if (!(await this.verifyMasterPassword(email, masterPassword))) throw new Error("wrong master password");
    const { items } = await this.sync<ItemBody>({});
    // A vault opened through emergency access belongs to someone else: it is not part of "my" export.
    const mine = new Set(this.vaults().filter((v) => v.kind !== "emergency").map((v) => v.id));
    return items.filter((i) => !i.deleted && i.body && mine.has(i.vault_id)).map((i) => ({ vault_id: i.vault_id, body: i.body! }));
  }

  /** Adds exported items as new items (new ids) to a vault (default: personal). Returns how many. */
  async importItems(items: ExportItem[], vaultId?: string): Promise<number> {
    return (await this.importWithDuplicates(items, "keep", vaultId)).added;
  }

  /**
   * Imports items from another password manager (importers.ts) into a vault
   * (default: personal), handling items with the same URL and username as
   * `mode` says. Items are encrypted here before upload, like putItem.
   */
  async importWithDuplicates(
    items: ExportItem[],
    mode: DuplicateMode,
    vaultId?: string,
    onProgress?: (done: number, total: number) => void,
  ): Promise<{ added: number; replaced: number; duplicates: number }> {
    const target = this.vaultKey(vaultId).id;
    const existing =
      mode === "keep"
        ? []
        : (await this.sync()).items
            .filter((i) => i.vault_id === target && !i.deleted && i.body)
            .map((i) => ({ vault_id: i.vault_id, id: i.id, revision: i.revision, body: i.body! }));
    const plan: ImportPlan = planImport(items, existing, mode);
    const total = plan.replace.length + plan.add.length;
    let done = 0;
    onProgress?.(0, total);
    for (const r of plan.replace) {
      await this.putItem(r.id, r.revision, r.body, r.vault_id);
      onProgress?.(++done, total);
    }
    // #2321: new items go IMPORT_BATCH_MAX at a time (POST /api/items/batch) and the manifest is signed once per
    // batch, not twice per item: 1,500 items are ~30 requests. What went in before a closed tab stays signed.
    // The first batch is IMPORT_FIRST_BATCH items: the page times it and shows the time left from it.
    for (let i = 0; i < plan.add.length; ) {
      const chunk = plan.add.slice(i, i + (i === 0 ? IMPORT_FIRST_BATCH : IMPORT_BATCH_MAX));
      i += chunk.length;
      await this.putNewItems(chunk, target);
      done += chunk.length;
      onProgress?.(done, total);
    }
    return { added: plan.add.length, replaced: plan.replace.length, duplicates: plan.duplicates };
  }

  /** Re-wraps VK under the new password. Items are untouched. KDF may only be raised. */
  async changePassword(newPassword: string, newKdf?: KdfParams): Promise<void> {
    await this.rewrap(newPassword, newKdf, this.dkInUse);
  }

  /**
   * Re-wraps VK under the password and the given device key (null: none).
   * The server stores whether the account now uses a device key.
   */
  private async rewrap(password: string, newKdf: KdfParams | undefined, dk: string | null): Promise<void> {
    const k = this.need();
    if (!k.ak) throw new Error("unlock with the master password to change it");
    const kdf = newKdf ?? k.kdf;
    assertKdfUpgradeOnly(k.kdf, kdf);
    const salt = newSalt();
    let mk = await deriveMasterKey(password, salt, kdf);
    if (dk) {
      const plain = mk;
      mk = await applyDeviceKey(plain, dk);
      plain.fill(0);
    }
    const newAk = await deriveAuthKey(mk);
    await this.call("POST", "/api/account/password", {
      ak: toB64url(k.ak),
      new_ak: toB64url(newAk),
      new_salt: toB64url(salt),
      new_kdf: kdf,
      new_wrapped_vk: await wrapVaultKey(await deriveKek(mk), k.vk, k.accountId),
      device_key: !!dk,
    });
    mk.fill(0);
    k.ak.fill(0);
    this.keys = { ...k, ak: newAk, kdf };
    this.dkInUse = dk;
  }

  /** True when the vault was opened by password with a device key. */
  get usesDeviceKey(): boolean {
    return this.dkInUse !== null;
  }

  /** True when the vault was opened with the master password (not a passkey): needed to change password or device key. */
  get unlockedByPassword(): boolean {
    return !!this.keys?.ak;
  }

  /**
   * Turns the device key on: a new key is made, kept on this device, and from
   * now on needed (with the password) on every new device. Needs a password
   * unlock (not a passkey) and asks for the password again. Returns the key,
   * to be written down (emergency kit).
   */
  async enableDeviceKey(email: string, password: string): Promise<string> {
    if (!this.deviceKeys) throw new Error("this app cannot keep a device key");
    if (!(await this.verifyMasterPassword(email, password))) throw new Error("wrong master password");
    const dk = newDeviceKey();
    await this.rewrap(password, undefined, dk);
    await this.deviceKeys.set(email, dk);
    return dk;
  }

  /** Turns the device key off: the password alone opens the vault again. */
  async disableDeviceKey(email: string, password: string): Promise<void> {
    if (!(await this.verifyMasterPassword(email, password))) throw new Error("wrong master password");
    await this.rewrap(password, undefined, null);
    await this.deviceKeys?.remove(email);
  }

  /** Keeps a device key typed from the emergency kit on this device (then sign in again). */
  async rememberDeviceKey(email: string, key: string): Promise<void> {
    if (!this.deviceKeys) throw new Error("this app cannot keep a device key");
    parseDeviceKey(key);
    await this.deviceKeys.set(email, key);
  }

  /**
   * Deletes the account and everything the server keeps for it (see the server's
   * POST /api/account/delete). The master password is asked again (works after a
   * passkey unlock too) and the account email must be typed. On a 409 the error
   * carries `body.shared_vaults` (vaults where this account is the only owner and
   * others are members) and `body.domains` (purchased domains still running).
   * This client is signed out and locked afterwards.
   */
  async deleteAccount(email: string, masterPassword: string, confirmEmail: string): Promise<{ vaults: number; files: number }> {
    this.need();
    const { mk } = await this.keyFromPassword(email, masterPassword);
    const ak = await deriveAuthKey(mk);
    mk.fill(0);
    try {
      const r = await this.call<{ vaults: number; files: number }>("POST", "/api/account/delete", { ak: toB64url(ak), confirm_email: confirmEmail });
      this.token = null;
      this.lock();
      return { vaults: r.vaults, files: r.files };
    } finally {
      ak.fill(0);
    }
  }

  // ---------- key-only mode (#1656) ----------

  /** Whether the account is in key-only mode (GET /api/account). */
  async keyOnly(): Promise<boolean> {
    const r = await this.call<{ key_only?: boolean }>("GET", "/api/account");
    return r.key_only === true;
  }

  /**
   * Turns key-only mode on: the server drops the password-wrapped VK. Needs the master password, the
   * recovery code (proof it is written down) and two security keys registered as passkeys (409 otherwise).
   */
  async enableKeyOnly(email: string, password: string, recoveryCode: string): Promise<void> {
    this.need();
    const ak = await this.authKeyOf(email, password);
    const rak = await deriveRecoveryAuthKey(recoveryCode);
    try {
      await this.call("POST", "/api/account/key-only", { ak: toB64url(ak), rak: toB64url(rak) });
    } finally {
      ak.fill(0);
      rak.fill(0);
    }
  }

  /** Turns key-only mode off: the VK this device holds is wrapped under the master password again. */
  async disableKeyOnly(email: string, password: string): Promise<void> {
    const k = this.need();
    const { mk } = await this.keyFromPassword(email, password);
    try {
      const ak = await deriveAuthKey(mk);
      await this.call("POST", "/api/account/key-only/off", {
        ak: toB64url(ak),
        wrapped_vk: await wrapVaultKey(await deriveKek(mk), k.vk, k.accountId),
      });
      ak.fill(0);
    } finally {
      mk.fill(0);
    }
  }

  // ---------- recovery code ----------

  /**
   * #5864: a new recovery code while signed in, for whoever no longer has the old one. Made here; nothing is
   * sent until replaceRecoveryCode, so the old code stays good until the new one was written down and typed back.
   */
  newRecoveryCode(): string {
    return newRecoveryCode().code;
  }

  /**
   * #5864 step 1: the master password, and which second step the server asks for (with a security key, the
   * request to touch it with: pass it to navigator.credentials.get and the answer to replaceRecoveryCode).
   */
  async recoveryCodeOptions(email: string, password: string): Promise<RecoveryCodeOptions> {
    this.need();
    const ak = await this.authKeyOf(email, password);
    try {
      const r = await this.call<{ second: boolean; kinds: SecondKind[]; challenge_id?: string; options?: Record<string, unknown> }>(
        "POST", "/api/account/recovery-code/options", { ak: toB64url(ak) },
      );
      return { second: r.second, kinds: r.kinds, ...(r.challenge_id ? { challengeId: r.challenge_id } : {}), ...(r.options ? { options: r.options } : {}) };
    } finally {
      ak.fill(0);
    }
  }

  /**
   * #5864 step 2: `code` (from newRecoveryCode, typed back by the person) replaces the account's recovery code.
   * The vault key this device holds open is wrapped under it; only that and the code's proof (RAK) are sent.
   * Nothing else changes: the vault key, the items, passkeys, security keys and every session stay.
   * second: the answer for the step recoveryCodeOptions named (none on an account without a second step).
   */
  async replaceRecoveryCode(email: string, password: string, code: string, second: RecoveryCodeSecond = {}): Promise<void> {
    const k = this.need();
    const ak = await this.authKeyOf(email, password);
    const rak = await deriveRecoveryAuthKey(code);
    try {
      const wrapped = await wrapVaultKeyForRecovery(code, k.vk, k.accountId);
      // the wrap opens with the code before it replaces the one on paper
      (await unwrapVaultKeyWithRecovery(code, wrapped, k.accountId)).fill(0);
      await this.call("POST", "/api/account/recovery-code", {
        ak: toB64url(ak),
        recovery_wrapped_vk: wrapped,
        recovery_auth: toB64url(rak),
        key_gen: k.vaults.get(k.accountId)?.keyGen ?? 0,
        ...(second.credential ? { kind: "security_key", challenge_id: second.challengeId, credential: second.credential } : {}),
        ...(second.totp ? { kind: "totp", code: second.totp } : {}),
        ...(second.backupCode ? { kind: "backup", code: second.backupCode } : {}),
      });
    } finally {
      ak.fill(0);
      rak.fill(0);
    }
  }

  /**
   * Forgotten master password: the recovery code unwraps VK locally, the vault
   * is re-wrapped under a new password, and a NEW recovery code replaces the
   * used one. Every session is signed out; this client is then signed in.
   * Returns the new recovery code (show it once).
   */
  async recover(email: string, code: string, newPassword: string, second: RecoverySecond = {}): Promise<{ recoveryCode: string; unlocked: boolean }> {
    const rak = toB64url(await deriveRecoveryAuthKey(code));
    this.token = null;
    const salt = newSalt();
    let mk: Bytes | null = null;
    let vk: Bytes | null = null;
    const next = newRecoveryCode();
    let grant: string | null = null;
    // Audit T-11: whoever took the account over may have read the VK. The reset makes a NEW VK:
    // every live item's IK and the private key are re-wrapped under it here, and the server
    // refuses a reset that leaves anything under the old one (409: the vault changed, start over).
    for (let attempt = 0; ; attempt++) {
      // a TOTP or backup code is good once: after the first start, the grant it gave stands for it
      const proof: Record<string, unknown> = grant
        ? { grant }
        : { ...(second.totp ? { totp: second.totp } : {}), ...(second.backupCode ? { backup_code: second.backupCode } : {}), ...(second.hold ? { hold: true } : {}) };
      const r = await this.call<RecoveryStart>("POST", "/api/recovery/start", { email, rak, ...proof });
      grant = r.grant ?? null;
      const oldVk = await unwrapVaultKeyWithRecovery(code, r.recovery_wrapped_vk, r.account_id);
      vk?.fill(0);
      vk = newVaultKey();
      try {
        mk ??= await deriveMasterKey(newPassword, salt, r.kdf);
        const live = r.items ?? [];
        const items = await rewrapItemKeys(oldVk, vk, live);
        let newWpk: string | null = null;
        if (r.wrapped_private_key) {
          const sk = await unwrapPrivateKey(oldVk, r.wrapped_private_key, r.account_id);
          newWpk = await wrapPrivateKey(vk, sk, r.account_id);
          sk.fill(0);
        }
        // #1761: the X-Wing seed moves to the new VK too (the server refuses a reset that leaves it behind)
        let newWpk2: string | null = null;
        if (r.wrapped_private_key_v2) {
          const seed = await unwrapPrivateKeyV2(oldVk, r.wrapped_private_key_v2, r.account_id);
          newWpk2 = await wrapPrivateKeyV2(vk, seed, r.account_id);
          seed.fill(0);
        }
        const keyGen = r.key_gen ?? 0;
        // the vault as it will be, signed under the new key (the old manifest's MAC used the old VK)
        const manifest = await signManifest(vk, r.account_id, keyGen + 1, r.seq ?? 0, await itemsHash(live.map((it) => [it.id, it.revision] as const)));
        // a large vault goes to the stage in parts first; the reset applies them all at once
        const last = items.splice(Math.max(0, items.length - RECOVERY_CHUNK));
        for (let i = 0; i < items.length; i += RECOVERY_CHUNK) {
          await this.call("POST", "/api/recovery/stage", { email, rak, grant, key_gen: keyGen, items: items.slice(i, i + RECOVERY_CHUNK) });
        }
        await this.call("POST", "/api/recovery/reset", {
          email,
          rak,
          grant,
          new_salt: toB64url(salt),
          new_kdf: r.kdf,
          new_ak: toB64url(await deriveAuthKey(mk)),
          new_wrapped_vk: await wrapVaultKey(await deriveKek(mk), vk, r.account_id),
          new_recovery_wrapped_vk: await wrapVaultKeyForRecovery(next.code, vk, r.account_id),
          new_recovery_auth: toB64url(await deriveRecoveryAuthKey(next.code)),
          key_gen: keyGen,
          items: last,
          new_wrapped_private_key: newWpk,
          ...(newWpk2 ? { new_wrapped_private_key_v2: newWpk2 } : {}),
          manifest,
        });
        break;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) {
          mk?.fill(0);
          vk.fill(0);
          throw e;
        }
      } finally {
        oldVk.fill(0);
      }
    }
    mk!.fill(0);
    vk!.fill(0);
    // The reset turned the device key off (the server clears it): forget it here.
    try {
      await this.deviceKeys?.remove(email);
    } catch {}
    // The reset is done: the new code must reach the caller even if signing in fails right now.
    let unlocked = true;
    try {
      await this.login(email, newPassword);
    } catch {
      unlocked = false;
    }
    return { recoveryCode: next.code, unlocked };
  }

  // ---------- passkeys (WebAuthn PRF) ----------
  // The browser part (navigator.credentials) lives in the app; these methods
  // carry the server round trips and the key wrapping. The PRF output never
  // leaves this object.

  /**
   * Options for navigator.credentials.create, plus the PRF salt to evaluate.
   * Asks for the master password again (the server checks it at each step);
   * the derived key is kept only until addPasskey for this challenge.
   */
  async passkeyRegistrationOptions(email: string, password: string, kind: PasskeyKind = "platform"): Promise<PasskeyChallenge> {
    this.need();
    const ak = await this.authKeyOf(email, password);
    const ch = await this.call<PasskeyChallenge>("POST", "/api/passkeys/register/options", {
      ak: toB64url(ak),
      ...(kind === "security_key" ? { kind } : {}),
    });
    this.passkeyAk.set(ch.challenge_id, ak);
    return ch;
  }

  /** Stores a new passkey whose PRF output wraps VK. `credential` must not contain PRF results. */
  async addPasskey(challengeId: string, credential: unknown, prf: Uint8Array): Promise<void> {
    const k = this.need();
    const ak = this.passkeyAk.get(challengeId);
    this.passkeyAk.delete(challengeId);
    try {
      await this.call("POST", "/api/passkeys/register/verify", {
        challenge_id: challengeId,
        credential,
        wrapped_vk: await wrapVaultKeyForPasskey(prf, k.vk, k.accountId),
        ...(ak ? { ak: toB64url(ak) } : {}),
      });
    } finally {
      ak?.fill(0);
    }
  }

  /** kind: this device's own authenticator ("platform") or a removable security key such as a YubiKey ("security_key"). */
  listPasskeys(): Promise<{ passkeys: { id: string; created_at: number; kind: PasskeyKind; transports: string[] }[] }> {
    return this.call("GET", "/api/passkeys");
  }

  /** Removes a passkey. Asks for the master password again. */
  async deletePasskey(id: string, email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("DELETE", `/api/passkeys/${encodeURIComponent(id)}`, { ak: toB64url(ak) });
  }

  /**
   * Options for navigator.credentials.get, plus a PRF salt per allowed credential. #3506: `pinless` asks for a
   * touch without the PIN (userVerification "discouraged"), for a device that holds a wrap (loginWithPinWrap).
   */
  passkeyLoginOptions(email: string, opts: { pinless?: boolean } = {}): Promise<PasskeyChallenge> {
    return this.call("POST", "/api/passkey/login/options", { email, ...(opts.pinless ? { pinless: true } : {}) });
  }

  /**
   * Finishes a passkey sign-in. With a PRF output the vault is unlocked and
   * true is returned. Without one (authenticator lacks PRF) the session is
   * still created but the vault stays locked: unlock with the master password.
   */
  async loginWithPasskey(challengeId: string, credential: unknown, prf: Uint8Array | null, opts: { offerPinWrap?: boolean } = {}): Promise<boolean> {
    this.madePinWrap = null;
    const r = await this.passkeyLogin(challengeId, credential, opts.offerPinWrap ? { pin_wrap: "new" } : {});
    if (!prf) return false;
    this.keepFirst(r as { first?: unknown });
    const vk = await unwrapVaultKeyWithPasskey(prf, r.wrapped_vk, r.account_id);
    await this.openVaults(r.account_id, null, vk, r.kdf);
    // #3506: opened with a security key and its PIN, on an account with "PIN not required": this device's wrap
    const made = r.pin_wrap;
    if (made && typeof made.id === "string" && typeof made.secret === "string") this.madePinWrap = await this.pinWrapFor(made.id, made.secret);
    return true;
  }

  private async passkeyLogin(challengeId: string, credential: unknown, extra: Record<string, unknown>) {
    this.lock();
    this.token = null;
    const sk = await this.newSessionKeyField();
    const r = await this.timed("login", () =>
      this.call<{
        token: string;
        account_id: string;
        wrapped_vk: string;
        kdf: KdfParams;
        bound?: boolean;
        server_time?: number;
        pin_secret?: string;
        pin_wrap?: { id?: unknown; secret?: unknown };
      }>("POST", "/api/passkey/login", { challenge_id: challengeId, credential, ...extra, ...sk.field, include: CapClient.FIRST_INCLUDE }),
    );
    this.token = r.token;
    this.sessionKey = r.bound ? sk.pair : null;
    this.learnClock(r.server_time);
    return r;
  }

  private async pinWrapFor(id: string, secretB64: string): Promise<PinWrap> {
    const k = this.need();
    const secret = fromB64url(secretB64);
    try {
      return { id, wrapped: await wrapVaultKeyForPinWrap(secret, k.vk, k.accountId, id) };
    } finally {
      secret.fill(0);
    }
  }

  /**
   * #3506: the wrap made for this device at the last unlock (or when the PIN was made optional), to be sealed by the
   * device under a key of its own; null when none was made. Given once.
   */
  takePinWrap(): PinWrap | null {
    const w = this.madePinWrap;
    this.madePinWrap = null;
    return w;
  }

  /**
   * #3506: opens the vault with a security key touched WITHOUT its PIN (options from passkeyLoginOptions(email,
   * { pinless: true })) and this device's wrap. The server gives its half only for a live wrap of an account with
   * "PIN not required"; otherwise the sign-in is refused (401) or opens nothing, and this throws: the device drops
   * its wrap and asks for the PIN.
   */
  async loginWithPinWrap(challengeId: string, credential: unknown, w: PinWrap): Promise<void> {
    this.madePinWrap = null;
    const r = await this.passkeyLogin(challengeId, credential, { pin_wrap: w.id });
    if (typeof r.pin_secret !== "string") {
      this.token = null;
      throw new PinWrapRefused();
    }
    const secret = fromB64url(r.pin_secret);
    let vk: Bytes;
    try {
      vk = await unwrapVaultKeyWithPinWrap(secret, w.wrapped, r.account_id, w.id);
    } catch {
      this.token = null;
      throw new PinWrapRefused();
    } finally {
      secret.fill(0);
    }
    this.keepFirst(r as { first?: unknown });
    await this.openVaults(r.account_id, null, vk, r.kdf);
  }

  // ---------- the security key's PIN, required or not (#3506) ----------

  /** Whether the account's security keys open without the PIN on devices opened with it once, and those devices. */
  /** #5728: whether the audit log of this account is on (it is unless the person turned it off). */
  async auditLogOn(): Promise<boolean> {
    const r = await this.call<{ on?: boolean }>("GET", "/api/account/audit-log");
    return r.on !== false;
  }

  /** #5728: turns the audit log of this account off or back on (asks for the master password). */
  async setAuditLog(email: string, password: string, on: boolean): Promise<boolean> {
    const ak = await this.authKeyOf(email, password);
    const r = await this.call<{ on: boolean }>("POST", "/api/account/audit-log", { ak: toB64url(ak), on });
    return r.on;
  }

  async keyPinStatus(): Promise<KeyPinStatus> {
    const r = await this.call<{ optional?: boolean; devices?: KeyPinDevice[] }>("GET", "/api/account/key-pin");
    return { optional: r.optional === true, devices: Array.isArray(r.devices) ? r.devices : [] };
  }

  /**
   * The two touches that turn "PIN not required" on: `pin` (with the PIN) and `trial` (without it). Asks for the
   * master password again (kept only until allowKeyWithoutPin).
   */
  async keyPinOptions(email: string, password: string): Promise<KeyPinChallenges> {
    this.need();
    const ak = await this.authKeyOf(email, password);
    const ch = await this.call<KeyPinChallenges>("POST", "/api/account/key-pin/options", { ak: toB64url(ak) });
    this.passkeyAk.set(ch.pin.challenge_id, ak);
    return ch;
  }

  /**
   * Turns "PIN not required" on with the two touches; returns this device's wrap to seal (takePinWrap is not
   * needed). A key that refused the touch without the PIN gives ApiError 409 { reregister: true }.
   */
  async allowKeyWithoutPin(ch: KeyPinChallenges, pinCredential: unknown, trialCredential: unknown): Promise<PinWrap | null> {
    this.need();
    const ak = this.passkeyAk.get(ch.pin.challenge_id);
    this.passkeyAk.delete(ch.pin.challenge_id);
    if (!ak) throw new Error("ask for the options first");
    try {
      const r = await this.call<{ wrap?: { id: string; secret: string } | null }>("POST", "/api/account/key-pin", {
        optional: true,
        ak: toB64url(ak),
        pin: { challenge_id: ch.pin.challenge_id, credential: pinCredential },
        trial: { challenge_id: ch.trial.challenge_id, credential: trialCredential },
      });
      return r.wrap ? await this.pinWrapFor(r.wrap.id, r.wrap.secret) : null;
    } finally {
      ak.fill(0);
    }
  }

  /** Back to the default: the PIN is asked on every device, and every device's wrap stops opening anything. */
  async requireKeyPin(email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("POST", "/api/account/key-pin", { optional: false, ak: toB64url(ak) });
  }

  /** One device no longer opens without the PIN. Asks for the master password again. */
  async removeKeyPinDevice(id: string, email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("DELETE", `/api/account/key-pin/devices/${encodeURIComponent(id)}`, { ak: toB64url(ak) });
  }
  // ---------- email aliases (v0.3) ----------
  // The server sees alias addresses and sender domains, never which site an
  // alias is for: that link lives in the encrypted item (`alias`, `alias_nonce`).

  /** Whether aliases are enabled on this server, its domain, and where mail is forwarded. */
  aliasSettings(): Promise<AliasSettings> {
    return this.call("GET", "/api/aliases/settings");
  }

  /**
   * Sets the address aliases forward to. Without a relay it must be a verified destination
   * in Email Routing; with one (`relay`) the server mails it a confirmation link, and
   * `link` says whether that was sent.
   */
  async setAliasDestination(address: string): Promise<{ link: string | null }> {
    const r = await this.call<{ link?: string | null }>("PUT", "/api/aliases/settings", { destination: address });
    return { link: r?.link ?? null };
  }

  /**
   * #2462: what the screens ask right after an unlock, in one GET /api/account (emailStatus() and keyOnly()
   * each make their own call: two more round trips before the vault is usable).
   */
  async accountStatus(): Promise<{ verified: boolean; verifyBy: number | null; keyOnly: boolean }> {
    // #3353: the status the sign-in's answer carried, when it is this session's account
    const kept = this.takeFirst("status");
    const r = kept && kept.account_id === this.keys?.accountId ? kept : await this.call<{ email_verified?: boolean; email_verify_by?: number; key_only?: boolean }>("GET", "/api/account");
    return { verified: r.email_verified !== false, verifyBy: r.email_verify_by ?? null, keyOnly: r.key_only === true };
  }

  /** Whether the account's own address is proven; unproven accounts are removed at `verifyBy`. */
  async emailStatus(): Promise<{ verified: boolean; verifyBy: number | null }> {
    const r = await this.call<{ email_verified?: boolean; email_verify_by?: number }>("GET", "/api/account");
    return { verified: r.email_verified !== false, verifyBy: r.email_verify_by ?? null };
  }

  /** Mails the account's confirmation link again (at most once a minute). */
  async resendEmailLink(): Promise<void> {
    await this.call("POST", "/api/account/email/resend");
  }

  /**
   * From the sign-in screen, before any sign-in (監査 T-08, #1547): asks for a new confirmation link for this
   * address. The server answers the same whatever the address is; a link goes out only to an unproven account.
   */
  async resendEmailLinkTo(email: string): Promise<void> {
    await this.call("POST", "/api/email/resend", { email: email.trim().toLowerCase() });
  }

  /** Relay mode: mails the destination's confirmation link again (at most once a minute). */
  async resendAliasLink(): Promise<void> {
    await this.call("POST", "/api/aliases/settings/resend");
  }

  listAliases(): Promise<{ aliases: AliasInfo[] }> {
    return this.call("GET", "/api/aliases");
  }

  /**
   * Creates an alias. With `siteUrl` the alias is bound to that site: the
   * returned `alias_nonce` and `address` belong in the item body. Without it
   * the alias is unbound until {@link bindAlias}.
   */
  /**
   * `domain`: one of this account's active own domains (cloud edition);
   * default the server's alias domain.
   */
  async createAlias(siteUrl?: string | null, domain?: string | null): Promise<{ id: string; address: string; alias_nonce: string | null }> {
    const local = generateAliasLocal();
    const site = siteOf(siteUrl);
    if (!domain) {
      // The server's alias domain: the server picks the address (a ready-made one when it has
      // them, on a pool subdomain), so the site is bound once the real address is known.
      // No settings read first: a server without aliases answers this POST with 404 anyway.
      const r = await this.call<{ id: string; address: string }>("POST", "/api/aliases", { local }).catch((e) => {
        throw e instanceof ApiError && e.status === 404 ? new ApiError(404, "aliases are not enabled on this server") : e;
      });
      const nonce = site ? await this.bindAlias(r.id, r.address, siteUrl!) : null;
      return { id: r.id, address: r.address, alias_nonce: nonce };
    }
    const address = `${local}@${domain}`;
    const nonce = site ? newAliasNonce() : null;
    const commitment = site && nonce ? await aliasCommitment(address, site, nonce) : undefined;
    const r = await this.call<{ id: string; address: string }>("POST", "/api/aliases", { local, commitment, domain });
    return { id: r.id, address: r.address, alias_nonce: nonce };
  }

  /**
   * An alias on the user's own mail (free on every plan): `base` is either an address
   * (plus-addressing: you+tag@example.com) or a domain whose catch-all reaches the user
   * (tag@example.com). Nothing passes through this server; it only remembers the address.
   */
  async createOwnAlias(siteUrl: string | null | undefined, base: string): Promise<{ id: string; address: string; alias_nonce: string | null }> {
    // "you@gmail.com" → you+tag@gmail.com; "example.com" or "@example.com" → tag@example.com (catch-all)
    const b = base.trim().toLowerCase();
    const tag = generateAliasLocal();
    const at = b.lastIndexOf("@");
    const local = at > 0 ? b.slice(0, at).split("+")[0] : "";
    const domain = b.slice(at + 1);
    const address = local ? `${local}+${tag}@${domain}` : `${tag}@${domain}`;
    const site = siteOf(siteUrl);
    const nonce = site ? newAliasNonce() : null;
    const commitment = site && nonce ? await aliasCommitment(address, site, nonce) : undefined;
    const r = await this.call<{ id: string; address: string }>("POST", "/api/aliases/own", { address, commitment });
    return { id: r.id, address: r.address, alias_nonce: nonce };
  }

  /** Alias settings, or null when this server has no relay alias domain (own aliases still work). */
  async aliasSettingsOrNull(): Promise<AliasSettings | null> {
    try {
      return await this.aliasSettings();
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }

  // ---------- plan ----------

  /** The account's plan. `cloud: false` on a self-hosted server (no plans, no billing). */
  planInfo(): Promise<PlanInfo> {
    return this.call("GET", "/api/plan");
  }

  /** Binds an unbound alias to a site once. Returns the nonce to keep in the item. */
  async bindAlias(id: string, address: string, siteUrl: string): Promise<string> {
    const site = siteOf(siteUrl);
    if (!site) throw new Error("the item has no usable URL");
    const nonce = newAliasNonce();
    await this.call("PUT", `/api/aliases/${encodeURIComponent(id)}/commitment`, { commitment: await aliasCommitment(address, site, nonce) });
    return nonce;
  }

  async setAliasDisabled(id: string, disabled: boolean): Promise<void> {
    await this.call("POST", `/api/aliases/${encodeURIComponent(id)}/${disabled ? "disable" : "enable"}`, {});
  }

  // ---------- remote MCP tokens (v0.2) ----------

  listMcpTokens(): Promise<{ tokens: McpTokenInfo[] }> {
    return this.call("GET", "/api/mcp-tokens");
  }

  /**
   * The token is shown once; the server keeps only its SHA-256. Asks for the master password
   * again (audit T-05). days: 1–365 (server default 90). scope: "alias" (every tool, the default)
   * or "read" (no create_alias).
   */
  // ---------- service accounts (v1.1): tokens for the command line, the local MCP and CI ----------

  /**
   * Signs in with a service account token. No master password: the token itself
   * holds what opens the vaults it was given (and nothing else). The keys stay on
   * this machine; the server only checks the token's auth key.
   */
  async loginService(token: string): Promise<void> {
    const t = parseServiceToken(token);
    const keys = await serviceKeys(t.secret);
    t.secret.fill(0);
    this.lock();
    this.token = null;
    try {
      const sk = await this.newSessionKeyField();
      // #3408: `include` asks for the vault list in this answer (first.vaults = the body of GET /api/vaults, #3352): one round trip less
      const r = await this.timed("login", () => this.call<LoginAnswer>("POST", "/api/service-accounts/login", { account_id: t.accountId, ak: toB64url(keys.ak), ...sk.field, include: ["vaults"] }));
      if (!r.token || r.account_id !== t.accountId) throw new Error("sign-in was not finished");
      this.token = r.token;
      this.sessionKey = r.bound ? sk.pair : null;
      this.learnClock(r.server_time);
      const tv = CapClient.now();
      const rtv = this.roundTrips;
      // a server before #3352 ignores `include` (no `first`): the list is asked for as before. Either way it goes through the same checks below
      this.keepFirst(r as { first?: unknown });
      const vr = this.takeFirst("vaults") ?? (await this.call<VaultsResponse>("GET", "/api/vaults"));
      // vault keys are sealed to this public key: the server must not have another one on file
      if (vr.public_key !== toB64url(keys.publicKey)) throw new Error("the server's public key for this service account does not match its token");
      // #1818: one made since has an X-Wing key on file (its vault keys are sealed "x2." to it); it must be the token's.
      // One made before has none and keeps its v1 seals (the owner is told to make a new one).
      const has2 = typeof vr.public_key_v2 === "string" && vr.public_key_v2 !== "";
      if (has2 && vr.public_key_v2 !== toB64url(keys.publicKeyV2)) throw new Error("the server's post-quantum key for this service account does not match its token");
      if (!has2) keys.seed2.fill(0);
      const vaults = new Map<string, VaultEntry>();
      await this.openShared(keys.privateKey, t.accountId, vr, vaults, has2 ? keys.seed2 : null);
      this.keys = { accountId: t.accountId, ak: null, vk: new Uint8Array(32) as Bytes, kdf: { ...DEFAULT_KDF }, sk: keys.privateKey, seed2: has2 ? keys.seed2 : null, vaults };
      this.service = true;
      this.stage("vaults", CapClient.now() - tv, { vaults: vaults.size, rt: this.roundTrips - rtv });
    } catch (e) {
      keys.privateKey.fill(0);
      keys.seed2.fill(0);
      this.token = null;
      throw e;
    } finally {
      keys.ak.fill(0);
    }
  }

  /** #3640: where this account's own shared vaults stand on the way to post-quantum seals (counts only). */
  pqProgress(): Promise<PqProgress> {
    return this.call<PqProgress>("GET", "/api/account/pq");
  }

  /** Service accounts this account made, with the vaults each may open. */
  async serviceAccounts(): Promise<ServiceAccountInfo[]> {
    return (await this.call<{ service_accounts: ServiceAccountInfo[] }>("GET", "/api/service-accounts")).service_accounts;
  }

  /**
   * Makes a service account and gives it the shared vaults named (this account must own
   * each). Asks for the master password again. The token is returned once and never
   * kept: it is the only thing that opens what it was given.
   */
  async createServiceAccount(
    name: string,
    email: string,
    password: string,
    opts: { days?: number; vaults: { vaultId: string; role: "read" | "write" }[]; kind?: "machine" },
  ): Promise<{ id: string; token: string; expires_at: number | null }> {
    const k = this.need();
    if (this.service) throw new Error("not allowed for a service account");
    if (!opts.vaults.length) throw new Error("give the service account at least one vault");
    if (opts.kind === "machine" && (opts.vaults.length !== 1 || opts.vaults[0]!.role !== "read")) throw new Error("a machine key opens one vault, read only");
    const ownerAk = await this.authKeyOf(email, password);
    const sa = await newServiceAccount(this.baseUrl);
    try {
      const pub = toB64url(sa.keys.publicKey);
      const pub2 = toB64url(sa.keys.publicKeyV2);
      for (let attempt = 0; ; attempt++) {
        const grants = [];
        for (const g of opts.vaults) {
          const v = this.sharedVault(g.vaultId);
          if (v.role !== "owner") throw new Error("only an owner of the vault can give it to a service account");
          // #1818: sealed with X-Wing (v2) to the key made on this device just now
          grants.push({ vault_id: g.vaultId, role: g.role, key_gen: v.keyGen ?? 0, wrapped_vault_key: await sealVaultKeyV2(sa.keys.publicKeyV2, v.key, g.vaultId, sa.accountId) });
        }
        try {
          const r = await this.call<{ expires_at: number | null }>("POST", "/api/service-accounts", {
            account_id: sa.accountId,
            name,
            public_key: pub,
            public_key_v2: pub2,
            // the owner keeps both public keys under its own VK: a later grant checks the server did not swap them
            key_seal: await sealServiceKeys(k.vk, sa.accountId, sa.keys.publicKey, sa.keys.publicKeyV2),
            ak: toB64url(sa.keys.ak),
            owner_ak: toB64url(ownerAk),
            ...(opts.days ? { days: opts.days } : {}),
            ...(opts.kind ? { kind: opts.kind } : {}),
            grants,
          });
          // 監査 T-60: the key was made on this device; pin it in each vault given
          for (const g of opts.vaults) {
            try {
              await this.pinMember(g.vaultId, sa.accountId, pub, "service", pub2, { sealed2: true });
            } catch {
              /* shown as "not checked" in the member list, where the owner can confirm it */
            }
          }
          return { id: sa.accountId, token: sa.token, expires_at: r.expires_at };
        } catch (e) {
          if (!isKeyChanged(e) || attempt >= 2) throw e;
          await this.reloadVaults();
        }
      }
    } finally {
      ownerAk.fill(0);
      sa.keys.ak.fill(0);
      sa.keys.privateKey.fill(0);
      sa.keys.seed2.fill(0);
    }
  }

  /** Gives one more shared vault (owned by this account) to a service account, or changes its role there. */
  async grantServiceAccount(serviceId: string, vaultId: string, role: "read" | "write"): Promise<void> {
    const k = this.need();
    if (this.service) throw new Error("not allowed for a service account");
    const sa = (await this.serviceAccounts()).find((x) => x.id === serviceId);
    if (!sa) throw new Error("unknown service account");
    if (sa.vaults.some((v) => v.vault_id === vaultId)) return this.setVaultMemberRole(vaultId, serviceId, role);
    const publicKey = fromB64url(sa.public_key);
    let kept: { pk1: Bytes; pk2: Bytes | null };
    try {
      kept = await openServiceKeys(k.vk, sa.key_seal, serviceId);
    } catch {
      throw new Error("this service account's key cannot be checked here: make a new one");
    }
    if (toB64url(kept.pk1) !== sa.public_key) throw new Error("the server's public key for this service account was changed: refused");
    // #1818: the X-Wing key comes from the owner's own sealed copy, never from the server
    const pk2 = kept.pk2;
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      if (!pk2 && (v.v1Off || (await this.vaultV1Off(vaultId))))
        throw new OldKeyMembers([{ accountId: serviceId, email: "" }]);
      try {
        await this.call("POST", `/api/vaults/${encodeURIComponent(vaultId)}/members`, {
          account_id: serviceId,
          public_key: sa.public_key,
          role,
          key_gen: v.keyGen ?? 0,
          wrapped_vault_key: pk2 ? await sealVaultKeyV2(pk2, v.key, vaultId, serviceId) : await sealVaultKey(publicKey, v.key, vaultId, serviceId),
        });
        break;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
    // 監査 T-60: the key was checked against the owner's own sealed copy above
    try {
      await this.pinMember(vaultId, serviceId, sa.public_key, "service", pk2 ? toB64url(pk2) : null, { sealed2: !!pk2 });
    } catch (e) {
      throw new PinNotSaved(serviceId, e);
    }
  }

  /** Takes a vault away from a service account: the vault key is rotated, as for any member who leaves. */
  async revokeServiceVault(serviceId: string, vaultId: string, opts: { allowUnchecked?: boolean } = {}): Promise<void> {
    await this.removeVaultMember(vaultId, serviceId, opts);
  }

  /**
   * Deletes a service account. Every vault it could open gets a new key first, so
   * a copy of the token (or of a vault key it held) opens nothing written after.
   */
  async deleteServiceAccount(serviceId: string, opts: { allowUnchecked?: boolean } = {}): Promise<void> {
    if (this.service) throw new Error("not allowed for a service account");
    const sa = (await this.serviceAccounts()).find((x) => x.id === serviceId);
    if (!sa) throw new Error("unknown service account");
    for (const v of sa.vaults) if (this.need().vaults.has(v.vault_id)) await this.removeVaultMember(v.vault_id, serviceId, opts);
    await this.call("DELETE", `/api/service-accounts/${encodeURIComponent(serviceId)}`);
  }

  async createMcpToken(
    name: string,
    email: string,
    password: string,
    opts: { days?: number; scope?: McpScope } = {},
  ): Promise<{ id: string; token: string; expires_at: number; scope: McpScope }> {
    const ak = await this.authKeyOf(email, password);
    return this.call("POST", "/api/mcp-tokens", { name, ak: toB64url(ak), ...opts });
  }

  async revokeMcpToken(id: string): Promise<void> {
    await this.call("DELETE", `/api/mcp-tokens/${encodeURIComponent(id)}`);
  }
}

const serviceSealAad = (id: string) => `cap/v1/sa-pub|${id}`;
/** #1818: the owner's sealed copy of both public keys (X25519 ∥ X-Wing), under its VK. */
const serviceSealAadV2 = (id: string) => `cap/v2/sa-pub|${id}`;

async function sealServiceKeys(vk: Uint8Array, id: string, pk1: Uint8Array, pk2: Uint8Array): Promise<string> {
  const both = new Uint8Array(pk1.length + pk2.length);
  both.set(pk1);
  both.set(pk2, pk1.length);
  return wrap(vk, both, serviceSealAadV2(id));
}

/** The keys in a service account's key_seal: v2 (both keys; #1818) or v1 (X25519 only, made before #1818). */
async function openServiceKeys(vk: Uint8Array, seal: string, id: string): Promise<{ pk1: Bytes; pk2: Bytes | null }> {
  try {
    const both = await unwrap(vk, seal, serviceSealAadV2(id));
    if (both.length !== 32 + XWING.publicKey) throw new Error("bad key seal");
    return { pk1: both.slice(0, 32) as Bytes, pk2: both.slice(32) as Bytes };
  } catch {
    return { pk1: await unwrap(vk, seal, serviceSealAad(id)), pk2: null };
  }
}

/** #3640: GET /api/account/pq. A stage is the furthest step a shared vault reached (each needs the one before). */
export type PqStage = "waiting" | "keys" | "rotated" | "v1_off";
export interface PqProgress {
  /** this account holds an X-Wing key pair */
  my_key_v2: boolean;
  /** the shared vaults this account owns */
  vaults: { id: string; stage: PqStage; people: number; no_v2_key: number; v1_seals: number }[];
  stages: Record<PqStage, number>;
  /** service accounts this account made before #1818 (no X-Wing key) */
  old_service_accounts: number;
}

export interface ServiceAccountInfo {
  id: string;
  name: string;
  public_key: string;
  /** the public key wrapped by the owner's VK when it was made (checked before a later grant) */
  key_seal: string;
  created_at: number;
  expires_at: number | null;
  last_used_at: number | null;
  /** #1628: "machine" = a machine key (one vault, read only); null = a service account */
  kind?: "machine" | null;
  /** the address it last signed in from (with last_used_at) */
  last_used_ip?: string | null;
  /** #1818: false = made before service accounts had an X-Wing key (v1 seals only): make a new one */
  pq?: boolean;
  vaults: { vault_id: string; role: "read" | "write" }[];
}

/** One page of GET /api/sync (also a sign-in's first.sync[<vault>]). */
interface SyncPage {
  cursor: number;
  has_more: boolean;
  manifest?: unknown;
  items: {
    id: string;
    revision: number;
    wrapped_ik: string | null;
    body: string | null;
    updated_at: number;
    deleted: boolean;
    trashed?: boolean;
    trashed_at?: number;
  }[];
}

/** The body of GET /api/account as this client reads it (also a sign-in's first.status). */
interface AccountAnswer {
  account_id: string;
  wrapped_vk: string;
  key_only?: boolean;
  email_verified?: boolean;
  email_verify_by?: number;
}

/**
 * #3352/#3353: what a sign-in's answer carries when asked with `include` (server src/first.ts). first.sync of a
 * vault that did not fit is { vault_id, next: 0 }: that vault is read the usual way.
 */
interface FirstAnswer {
  vaults?: VaultsResponse;
  status?: AccountAnswer;
  sync?: Record<string, SyncPage | { vault_id: string; next: number }>;
}

interface VaultsResponse {
  public_key: string | null;
  wrapped_private_key: string | null;
  /** #1761: absent from a server before #1759; null until the account has an X-Wing pair */
  public_key_v2?: string | null;
  wrapped_private_key_v2?: string | null;
  /** rotate_due (#3101): a loan of the vault ended; its owner's device rotates the key */
  vaults: { id: string; kind: "personal" | "shared"; key_gen?: number; role: VaultRole; wrapped_vault_key: string | null; v1_off?: number | boolean; rotate_due?: number | boolean }[];
}

export interface PlanLimits {
  sharedVaultMembers: number;
  customDomains: number;
  [k: string]: number;
}

export interface PlanInfo {
  cloud: boolean;
  /** the server offers users' own alias domains */
  domains: boolean;
  plan: "self" | string;
  limits: PlanLimits;
  /** null when the server has no file storage */
  attachments?: { count: number; included: number | null; extra_jpy_per_month: number | null } | null;
}

/** The body of a 402 answer: the plan in force and the plan that would allow it. */
export interface PlanLimitError {
  error: "plan limit";
  plan: string;
  limit: number;
  upgrade: string | null;
}

export interface AliasSettings {
  enabled: boolean;
  domain: string;
  destination: string | null;
  /** the server relays alias mail itself: the destination must be confirmed by a mailed link */
  relay?: boolean;
  /** relay mode: whether the destination was confirmed (null without a relay) */
  destination_verified?: boolean | null;
  /** relay mode: when the pending link was mailed */
  link_sent_at?: number | null;
}

export interface AliasInfo {
  id: string;
  address: string;
  created_at: number;
  disabled_at: number | null;
  /** false until a site commitment was stored */
  bound: boolean;
  /** relay = mail passes through this server (Premium); own = the user's own mail (plus-address or catch-all), free */
  kind?: "relay" | "own";
  messages: number;
  last_message_at: number | null;
  senders: SenderStat[];
}

/** What a remote MCP token may do: "read" = no create_alias; "alias" = every tool. */
export type McpScope = "read" | "alias";

export interface McpTokenInfo {
  id: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
  /** null = no end (tokens made before audit T-05) */
  expires_at: number | null;
  scope: McpScope;
}


/** #1655: what unlocks the vault — this device's own authenticator, or a removable security key (YubiKey). */
export type PasskeyKind = "platform" | "security_key";

/** #3506: a device's wrap for "security key PIN not required": its id and the vault key under the server's half. */
export interface PinWrap {
  id: string;
  wrapped: string;
}

export interface KeyPinDevice {
  id: string;
  label: string;
  created_at: number;
  last_used_at: number | null;
}

export interface KeyPinStatus {
  optional: boolean;
  devices: KeyPinDevice[];
}

export interface KeyPinChallenges {
  pin: { challenge_id: string; options: Record<string, unknown> };
  trial: { challenge_id: string; options: Record<string, unknown> };
}

/** #3506: the server did not give its half for this device's wrap (setting off, device removed): ask for the PIN. */
export class PinWrapRefused extends Error {
  constructor() {
    super("this device can no longer open without the PIN");
  }
}

export interface PasskeyChallenge {
  challenge_id: string;
  /** PublicKeyCredentialCreationOptionsJSON or PublicKeyCredentialRequestOptionsJSON */
  options: Record<string, unknown>;
  /** credential id (base64url) → PRF salt (base64url); "" for a new credential */
  prf_salts: Record<string, string>;
}

const isRole = (r: unknown): r is VaultRole => r === "owner" || r === "write" || r === "read";

/** The pending changes of an offline copy that are well formed and for a vault this device can open. */
/**
 * 監査 T-10 for an offline copy: each kept manifest must verify under its vault's key, sign no
 * change past the copy's cursor, and (when it signs the cursor itself) hash to the live list kept
 * with it; every kept row must be in that list at its revision. A copy taken before manifests
 * existed carries none and opens as before.
 */
async function checkOfflineManifests(snap: OfflineSnapshot, vaults: Map<string, VaultEntry>): Promise<void> {
  const all = snap.manifests;
  if (all === undefined) return;
  if (!all || typeof all !== "object") throw new RollbackDetected(snap.account_id, "mac");
  for (const [vaultId, om] of Object.entries(all)) {
    const v = vaults.get(vaultId);
    if (!v) continue; // a shared vault this copy no longer opens
    const m = (om as Partial<OfflineManifest> | null)?.manifest;
    const live = (om as Partial<OfflineManifest> | null)?.live;
    if (!isManifest(m) || !Array.isArray(live)) throw new RollbackDetected(vaultId, "mac");
    if (m.key_gen !== (v.keyGen ?? 0)) {
      if (v.kind !== "shared") throw new RollbackDetected(vaultId, "mac");
      continue;
    }
    if (!(await verifyManifest(v.key, vaultId, m))) throw new RollbackDetected(vaultId, "mac");
    const cursor = snap.cursors?.[vaultId] ?? 0;
    if (m.seq > cursor) throw new RollbackDetected(vaultId, "items");
    const revs = new Map<string, number>();
    for (const e of live) {
      if (!Array.isArray(e) || typeof e[0] !== "string" || !Number.isSafeInteger(e[1])) throw new RollbackDetected(vaultId, "items");
      revs.set(e[0], e[1]);
    }
    if (m.seq === cursor && (await itemsHash(revs)) !== m.hash) throw new RollbackDetected(vaultId, "items");
    for (const r of snap.rows[vaultId] ?? []) if (revs.get(r.id) !== r.revision) throw new RollbackDetected(vaultId, "items");
  }
}

function readPending(list: unknown, vaults: Map<string, VaultEntry>): PendingChange[] {
  if (!Array.isArray(list)) return [];
  const ok = (p: PendingChange) =>
    !!p && (p.op === "put" || p.op === "delete") && typeof p.id === "string" && typeof p.vault_id === "string" && vaults.has(p.vault_id) &&
    Number.isInteger(p.base) && p.base >= 0 && Number.isFinite(p.at) &&
    (p.op === "delete" || (Number.isInteger(p.rev) && typeof p.wrapped_ik === "string" && typeof p.body === "string"));
  return (list as PendingChange[]).filter(ok).map((p) => ({ ...p }));
}

/** The server's stored form ({login, mfa, doc}) back into the upstream shape, so the same checks run on it. */
function passkeySitesRaw(v: unknown): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!v || typeof v !== "object" || Array.isArray(v)) return out;
  for (const [d, e] of Object.entries(v as Record<string, { login?: unknown; mfa?: unknown; doc?: unknown }>)) {
    if (!e || typeof e !== "object") continue;
    out[d] = { ...(e.login === true ? { passwordless: "allowed" } : {}), ...(e.mfa === true ? { mfa: "allowed" } : {}), ...(typeof e.doc === "string" ? { documentation: e.doc } : {}) };
  }
  return out;
}
