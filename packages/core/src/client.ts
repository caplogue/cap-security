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
  wrap,
  wrapVaultKey,
  wrapVaultKeyForPasskey,
} from "./crypto.ts";
import { type Bytes, fromB64url, newId, toB64url } from "./encoding.ts";
import { applyDeviceKey, DeviceKeyRequired, type DeviceKeyStore, newDeviceKey, parseDeviceKey } from "./devicekey.ts";
import { deriveRecoveryAuthKey, newRecoveryCode, unwrapVaultKeyWithRecovery, wrapVaultKeyForRecovery } from "./generate.ts";
import { DEFAULT_KDF, type KdfParams, assertKdfUpgradeOnly, isKdfAcceptable, isKdfParams } from "./params.ts";
import { aliasCommitment, generateAliasLocal, newAliasNonce } from "./alias.ts";
import { type SenderStat, siteOf } from "./leak.ts";
import type { ExportItem } from "./export.ts";
import { type DuplicateMode, type ImportPlan, planImport } from "./importers.ts";
import { type AttachmentRef, decryptFile, encryptFile } from "./attach.ts";
import { type ManifestSeqStore, RollbackDetected, type RollbackReason, type VaultManifest, isManifest, itemsHash, memoryManifestSeqs, signManifest, verifyManifest } from "./manifest.ts";
import {
  contactCode,
  generateAccountKeyPair,
  keyFingerprint,
  openEmergencyKey,
  openVaultKey,
  parseContactCode,
  publicKeyOf,
  sealEmergencyKey,
  sealVaultKey,
  unwrapPrivateKey,
  wrapPrivateKey,
} from "./keys.ts";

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

/** The second steps a sign-in can be finished with: a security key, a code from an authenticator app, a backup code. */
export type SecondKind = "security_key" | "totp" | "backup";

/** What POST /api/login answers: a session, or (with a security key or an authenticator app) the second step to finish. */
interface LoginAnswer {
  token?: string;
  account_id?: string;
  wrapped_vk?: string;
  /** options: only when the account has a security key. kinds: absent from servers before v0.40 (= security key). */
  second_factor?: { challenge_id: string; kinds?: SecondKind[]; options?: Record<string, unknown>; approve_url: string };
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
  finish(credential: unknown): Promise<LoginAnswer>;
  finishCode(kind: "totp" | "backup", code: string): Promise<LoginAnswer>;
  poll(signal?: AbortSignal): Promise<LoginAnswer>;
}) => Promise<LoginAnswer>;

/** The master password was right but the account asks for its security key and no handler was given. */
export class SecondFactorRequired extends Error {
  readonly approveUrl: string;
  constructor(approveUrl: string) {
    super("security key required");
    this.approveUrl = approveUrl;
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
}

export interface ItemBody {
  title: string;
  /** item kind (v0.16, kinds.ts); absent = login */
  kind?: "login" | "card" | "address" | "note" | "ssh" | "env";
  username?: string;
  password?: string;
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
}

/** A member of a shared vault, as the server lists it, with the fingerprint computed here. */
export interface VaultMember {
  account_id: string;
  email: string;
  role: VaultRole;
  /** base64url X25519 public key */
  public_key: string;
  /** keyFingerprint(public_key): compare it with the member out of band */
  fingerprint: string;
  created_at: number;
}

/** The account a contact code names, checked with the server, before anything is sealed to it. */
export interface ContactPreview {
  accountId: string;
  email: string;
  publicKey: string;
  fingerprint: string;
}

/** Sync position per vault id. */
export type SyncCursors = Record<string, number>;

type VaultEntry = VaultInfo & { key: Bytes; keyGen?: number };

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
  vaults: (VaultInfo & { key: string; keyGen?: number })[];
  dk: string | null;
}

/** 409 bodies that mean "reload the vault key and try again". */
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
  return url.replace(/\/+$/, "");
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
  /** Changes made offline and not sent yet (v0.23): kept in the offline copy. */
  private pending: PendingChange[] = [];
  /** Where this app keeps device keys (v0.22). null: device keys cannot be used here. */
  deviceKeys: DeviceKeyStore | null = null;
  /** The device key the vault was last unlocked with by password (kept to re-wrap on a password change). */
  private dkInUse: string | null = null;
  /**
   * Highest vault-manifest seq this device has verified, per vault (監査 T-10). In memory by
   * default; an app that keeps it on disk also catches a rollback across restarts.
   */
  manifestSeqs: ManifestSeqStore = memoryManifestSeqs();
  /** Live rows (id → revision) of each vault as of `cursor`, to check and sign its manifest (監査 T-10). */
  private heads = new Map<string, Head>();
  /** The last manifest verified per vault, with the cursor it was checked at (kept in the offline copy). */
  private verified = new Map<string, { manifest: VaultManifest; cursor: number }>();
  /**
   * Set when this session saw a server serve an older or incomplete copy of a vault (監査 T-10).
   * From then on every item write is refused with it, until lock(): what the screen shows may be
   * old, and nothing is written (or signed) on top of it.
   */
  rollback: RollbackDetected | null = null;

  /**
   * How requests reach the server (v0.40). The global fetch by default; the
   * command line and the local MCP put torFetch() from "@cap/core/tor" here.
   */
  fetch: typeof fetch = (input, init) => globalThis.fetch(input, init);

  constructor(baseUrl: string, token: string | null = null) {
    this.baseUrl = checkServerUrl(baseUrl);
    this.token = token;
  }

  /** Sessions of this account (devices signed in). */
  listSessions(): Promise<{ sessions: SessionInfo[] }> {
    return this.call("GET", "/api/sessions");
  }

  /** Signs out one session by id, or every OTHER session when id is omitted. */
  async revokeSessions(id?: string): Promise<number> {
    const r = await this.call<{ revoked: number }>("DELETE", id ? `/api/sessions/${encodeURIComponent(id)}` : "/api/sessions");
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
      for (const v of this.keys.vaults.values()) v.key.fill(0);
      this.keys.vk.fill(0);
    }
    this.keys = null;
    this.rows.clear();
    this.rowsComplete.clear();
    this.heads.clear();
    this.verified.clear();
    this.rollback = null;
    this.offline = null;
    this.pending = [];
    this.dkInUse = null;
  }

  /**
   * The open session (token and keys) as plain values, for the web vault to carry
   * across a page reload (apps/web/src/ui/keepopen.ts seals it with a key the page
   * cannot read out). null while locked or while an offline copy is open.
   */
  exportSession(): KeptSession | null {
    const k = this.keys;
    if (!k || this.offline || !this.token) return null;
    return {
      v: 1,
      origin: this.baseUrl,
      token: this.token,
      accountId: k.accountId,
      ak: k.ak ? toB64url(k.ak) : null,
      vk: toB64url(k.vk),
      kdf: k.kdf,
      sk: k.sk ? toB64url(k.sk) : null,
      vaults: [...k.vaults.values()].map(({ key, ...v }) => ({ ...v, key: toB64url(key) })),
      dk: this.dkInUse,
    };
  }

  /** Opens a session kept by exportSession(); false (and still locked) when it cannot be used. */
  restoreSession(s: KeptSession): boolean {
    if (!s || s.v !== 1 || s.origin !== this.baseUrl || typeof s.token !== "string" || typeof s.accountId !== "string") return false;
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
    this.token = s.token;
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
    const acct = await this.call<{ account_id: string; wrapped_vk: string }>("GET", "/api/account");
    if (acct.account_id !== k.accountId) throw new Error("the server answered for another account");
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
    const vaults = new Map<string, VaultEntry>([[snap.account_id, { id: snap.account_id, kind: "personal", role: "owner", key: vk }]]);
    let sk: Bytes | null = null;
    try {
      if (snap.wrapped_private_key) {
        sk = await unwrapPrivateKey(vk, snap.wrapped_private_key, snap.account_id);
        if (toB64url(await publicKeyOf(sk)) !== snap.public_key) throw new Error("the offline copy's key pair does not match");
        await this.openShared(
          sk,
          snap.account_id,
          { public_key: snap.public_key, wrapped_private_key: snap.wrapped_private_key, vaults: snap.vaults.map((v) => ({ ...v, kind: "shared" as const, role: isRole(v.role) ? v.role : ("read" as const) })) },
          vaults,
        );
      }
    } catch (e) {
      sk?.fill(0);
      for (const v of vaults.values()) v.key.fill(0);
      throw e;
    }
    try {
      await checkOfflineManifests(snap, vaults);
    } catch (e) {
      sk?.fill(0);
      for (const v of vaults.values()) v.key.fill(0);
      throw e;
    }
    this.keys = { accountId: snap.account_id, ak: null, vk, kdf: snap.kdf, sk, vaults };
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
    const vid = vaultId ?? k.accountId;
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
    return this.keys?.accountId ?? null;
  }

  /**
   * After the VK is unwrapped: makes sure the account has an X25519 key pair
   * (created here, on the device, the first time) and opens every vault key.
   * The server only ever receives the public key and the private key wrapped
   * by the VK.
   */
  private async openVaults(accountId: string, ak: Bytes | null, vk: Bytes, kdf: KdfParams): Promise<void> {
    const personal = { id: accountId, kind: "personal" as const, role: "owner" as const, key: vk };
    const vaults = new Map<string, VaultEntry>([[accountId, personal]]);
    let r: VaultsResponse;
    try {
      r = await this.call<VaultsResponse>("GET", "/api/vaults");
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
        return this.openVaults(accountId, ak, vk, kdf);
      }
    } else {
      sk = await unwrapPrivateKey(vk, r.wrapped_private_key, accountId);
      // The server must not hand out a public key that is not ours (others seal vault keys to it).
      if (toB64url(await publicKeyOf(sk)) !== r.public_key) {
        sk.fill(0);
        throw new Error("the server's public key for this account does not match its private key");
      }
    }
    await this.openShared(sk, accountId, r, vaults);
    this.keys = { accountId, ak, vk, kdf, sk, vaults };
  }

  private async openShared(sk: Bytes, accountId: string, r: VaultsResponse, vaults: Map<string, VaultEntry>): Promise<void> {
    for (const v of r.vaults) {
      if (v.id === accountId) continue;
      if (v.kind !== "shared" || !v.wrapped_vault_key) continue;
      try {
        const key = await openVaultKey(sk, v.wrapped_vault_key, v.id, accountId);
        vaults.get(v.id)?.key.fill(0);
        vaults.set(v.id, { id: v.id, kind: "shared", role: v.role, key, keyGen: v.key_gen ?? 0 });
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
    await this.openShared(k.sk, k.accountId, r, k.vaults);
  }

  /** Creates a shared vault owned by this account; add members with addVaultMember. */
  async createSharedVault(): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support vaults");
    const id = newId();
    const key = newVaultKey();
    await this.call("POST", "/api/vaults", {
      vault_id: id,
      wrapped_vault_key: await sealVaultKey(await publicKeyOf(k.sk), key, id, k.accountId),
    });
    k.vaults.set(id, { id, kind: "shared", role: "owner", key, keyGen: 0 });
    return id;
  }

  // ---------- shared vault members (v0.8) ----------

  /** This account's key fingerprint: what others compare before sealing a vault key to it. */
  async myFingerprint(): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support vaults");
    return keyFingerprint(await publicKeyOf(k.sk));
  }

  /**
   * Who a contact code belongs to, and its fingerprint, before anything is
   * sealed to it. The fingerprint is computed here from the key in the code
   * (not from what the server says); the server only confirms that the
   * account holds that key and tells its email.
   */
  async previewContact(code: string): Promise<ContactPreview> {
    const { accountId, publicKey } = parseContactCode(code);
    const pub = toB64url(publicKey);
    const r = await this.call<{ email: string }>("GET", `/api/contacts/${encodeURIComponent(accountId)}?public_key=${pub}`);
    return { accountId, email: r.email, publicKey: pub, fingerprint: await keyFingerprint(publicKey) };
  }

  /** Members of a shared vault, each with a fingerprint computed on this device. */
  async vaultMembers(vaultId: string): Promise<VaultMember[]> {
    const r = await this.call<{ members: Omit<VaultMember, "fingerprint">[] }>("GET", `/api/vaults/${encodeURIComponent(vaultId)}/members`);
    return Promise.all(r.members.map(async (m) => ({ ...m, fingerprint: await keyFingerprint(fromB64url(m.public_key)) })));
  }

  /**
   * Owner: adds a member by their contact code. Show previewContact(code)'s
   * fingerprint first and let the person confirm it matches what the member
   * reads from their own screen. The vault key is sealed here, to the key in
   * the code.
   */
  async addVaultMember(vaultId: string, code: string, role: VaultRole): Promise<void> {
    const k = this.need();
    const { accountId, publicKey } = parseContactCode(code);
    if (accountId === k.accountId) throw new Error("you are already a member");
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      try {
        await this.call("POST", `/api/vaults/${encodeURIComponent(vaultId)}/members`, {
          account_id: accountId,
          public_key: toB64url(publicKey),
          role,
          key_gen: v.keyGen ?? 0,
          wrapped_vault_key: await sealVaultKey(publicKey, v.key, vaultId, accountId),
        });
        return;
      } catch (e) {
        if (!isKeyChanged(e) || attempt >= 2) throw e;
        await this.reloadVaults();
      }
    }
  }

  /** Owner: changes a member's role. The last owner cannot step down. */
  async setVaultMemberRole(vaultId: string, accountId: string, role: VaultRole): Promise<void> {
    await this.call("PATCH", `/api/vaults/${encodeURIComponent(vaultId)}/members/${encodeURIComponent(accountId)}`, { role });
  }

  /**
   * Owner: removes a member and rotates the vault key. A new key is made here,
   * sealed to every remaining member (to the keys the server lists — they were
   * checked by fingerprint when each member was added), and every live item's
   * IK is re-wrapped under it. The server applies it all at once or not at
   * all; when the vault changed meanwhile this starts over (up to 3 times).
   */
  async removeVaultMember(vaultId: string, accountId: string): Promise<void> {
    const k = this.need();
    for (let attempt = 0; ; attempt++) {
      const v = this.sharedVault(vaultId);
      const members = await this.vaultMembers(vaultId);
      const items = await this.rawItems(vaultId);
      const next = newVaultKey();
      try {
        const sealed: Record<string, string> = {};
        for (const m of members) {
          if (m.account_id === accountId) continue;
          sealed[m.account_id] = await sealVaultKey(fromB64url(m.public_key), next, vaultId, m.account_id);
        }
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
        k.vaults.set(vaultId, { ...v, key: next, keyGen: r.key_gen });
        // the manifest is signed again under the new key (old members keep only the old one)
        await this.updateManifest(vaultId);
        return;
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

  // ---------- emergency access (v0.7) ----------

  /** The code a trusted contact hands to the grantor: "<account id>.<public key>". */
  async myContactCode(): Promise<string> {
    const k = this.need();
    if (!k.sk) throw new Error("this server does not support emergency access");
    return contactCode(k.accountId, await publicKeyOf(k.sk));
  }

  /** Contacts this account trusts, and accounts that trust this one. */
  async emergencyAccess(): Promise<{ trusted: EmergencyContact[]; trustedBy: EmergencyContact[] }> {
    const r = await this.call<{ trusted: EmergencyContact[]; trusted_by: (EmergencyContact & { wrapped_vk: string | null })[] }>(
      "GET",
      "/api/emergency",
    );
    return { trusted: r.trusted, trustedBy: r.trusted_by.map(({ wrapped_vk: _w, ...rest }) => rest) };
  }

  /**
   * Names a trusted contact by the code they gave you. The VK is sealed here,
   * to the public key in the code, and only the sealed form leaves the device.
   */
  async addTrustedContact(code: string, access: EmergencyAccessKind, waitDays: number): Promise<string> {
    const k = this.need();
    const { accountId: granteeId, publicKey } = parseContactCode(code);
    if (granteeId === k.accountId) throw new Error("you cannot be your own trusted contact");
    const id = newId();
    await this.call("POST", "/api/emergency", {
      id,
      grantee_id: granteeId,
      grantee_public_key: toB64url(publicKey),
      access,
      wait_days: waitDays,
      wrapped_vk: await sealEmergencyKey(publicKey, k.vk, k.accountId, granteeId),
    });
    return id;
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
    const r = await this.call<{ trusted_by: (EmergencyContact & { wrapped_vk: string | null })[] }>("GET", "/api/emergency");
    const e = r.trusted_by.find((x) => x.id === id);
    if (!e) throw new Error("unknown emergency access");
    if (e.state !== "granted" || !e.wrapped_vk) throw new Error("emergency access is not granted yet");
    const key = await openEmergencyKey(k.sk, e.wrapped_vk, e.account_id, k.accountId);
    k.vaults.get(e.account_id)?.key.fill(0);
    k.vaults.set(e.account_id, { id: e.account_id, kind: "emergency", role: e.access === "takeover" ? "write" : "read", key });
    return e.account_id;
  }

  private vaultKey(vaultId: string | undefined): { id: string; key: Bytes; keyGen: number } {
    const k = this.need();
    const id = vaultId ?? k.accountId;
    const v = k.vaults.get(id);
    if (!v) throw new Error("unknown vault");
    return { id, key: v.key, keyGen: v.keyGen ?? 0 };
  }

  // ---------- support desk: plain text to the operator (not end-to-end encrypted) ----------

  async supportList(): Promise<SupportTicket[]> {
    return (await this.call<{ tickets: SupportTicket[] }>("GET", "/api/support")).tickets;
  }

  async supportOpen(subject: string, body: string): Promise<SupportTicket> {
    return this.call<SupportTicket>("POST", "/api/support", { subject, body });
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

  /** For an edition's own endpoints (signed in as this client). */
  request<T>(method: string, path: string, body?: unknown): Promise<T> {
    return this.call<T>(method, path, body);
  }

  private async call<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    if (this.offline) throw new Error(OFFLINE_READ_ONLY);
    const h: Record<string, string> = { ...headers };
    if (body !== undefined) h["content-type"] = "application/json";
    if (this.token) h["authorization"] = `Bearer ${this.token}`;
    const res = await this.fetch(this.baseUrl + path, {
      method,
      headers: h,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    // A proxy or an error page may answer with something that is not JSON: report the status, not a SyntaxError.
    let data: { error?: string } = {};
    try {
      if (text) data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, res.ok ? "unexpected response" : res.statusText);
    }
    if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText, data as Record<string, unknown>);
    return data as T;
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
    const { salt, kdf, deviceKey } = await this.prelogin(email);
    return { ...(await this.passwordKey(email, password, salt, kdf, deviceKey)), kdf };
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
  ): Promise<{ accountId: string; recoveryCode: string; emailCheck?: "sent" | "failed" }> {
    const accountId = newId();
    const salt = newSalt();
    const mk = await deriveMasterKey(password, salt, kdf);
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
    });
    mk.fill(0);
    vk.fill(0);
    return { accountId, recoveryCode: recovery.code, ...(r?.email_check ? { emailCheck: r.email_check } : {}) };
  }

  /** prelogin → Argon2id → AK → session; unwraps VK locally with KEK. */
  async login(email: string, password: string, opts: { secondFactor?: SecondFactorHandler; ssoTicket?: string } = {}): Promise<void> {
    const { mk, dk, kdf } = await this.keyFromPassword(email, password);
    const ak = await deriveAuthKey(mk);
    this.token = null;
    let r = await this.call<LoginAnswer>("POST", "/api/login", { email, ak: toB64url(ak), ...(opts.ssoTicket ? { sso_ticket: opts.ssoTicket } : {}) });
    if (r.second_factor) {
      const sf = r.second_factor;
      if (!opts.secondFactor) {
        mk.fill(0);
        throw new SecondFactorRequired(sf.approve_url);
      }
      try {
        r = await opts.secondFactor({
          challengeId: sf.challenge_id,
          kinds: sf.kinds ?? ["security_key"],
          options: sf.options ?? {},
          approveUrl: sf.approve_url,
          finish: (credential) => this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, credential }),
          finishCode: (kind, code) => this.call<LoginAnswer>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id, kind, code }),
          poll: async (signal) => {
            for (;;) {
              if (signal?.aborted) throw new Error("cancelled");
              const res = await this.call<LoginAnswer & { pending?: boolean }>("POST", "/api/login/2fa", { challenge_id: sf.challenge_id });
              if (!res.pending) return res;
              await new Promise((ok) => setTimeout(ok, 2000));
            }
          },
        });
      } catch (e) {
        mk.fill(0);
        throw e;
      }
    }
    if (!r.token || !r.wrapped_vk || !r.account_id) throw new Error("sign-in was not finished");
    this.token = r.token;
    const vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
    mk.fill(0);
    await this.openVaults(r.account_id, ak, vk, kdf);
    this.dkInUse = dk;
  }

  // ----- security keys (second step of a master-password sign-in) -----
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

  /** The approve page (/#approve=<id>): what is signing in, which second steps it takes, and the options to touch the key with. */
  async pendingSignIn(id: string): Promise<{ ip: string | null; ua: string | null; created_at: number; expires_at: number; kinds?: SecondKind[]; options?: Record<string, unknown> }> {
    return this.call("GET", `/api/login/2fa/${encodeURIComponent(id)}`);
  }

  async approveSignIn(id: string, credential: unknown): Promise<void> {
    await this.call("POST", `/api/login/2fa/${encodeURIComponent(id)}/approve`, { credential });
  }

  /** Approves with a code from the authenticator app or a backup code instead of the key. */
  async approveSignInCode(id: string, kind: "totp" | "backup", code: string): Promise<void> {
    await this.call("POST", `/api/login/2fa/${encodeURIComponent(id)}/approve`, { kind, code });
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

  /** With an existing session token: re-derive keys from the password without a new login. */
  async unlock(email: string, password: string): Promise<void> {
    const { mk, dk, kdf } = await this.keyFromPassword(email, password);
    const ak = await deriveAuthKey(mk);
    const r = await this.call<{ account_id: string; wrapped_vk: string }>("GET", "/api/account");
    const vk = await unwrapVaultKey(await deriveKek(mk), r.wrapped_vk, r.account_id);
    mk.fill(0);
    await this.openVaults(r.account_id, ak, vk, kdf);
    this.dkInUse = dk;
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
    const k = this.need();
    if (this.offline) return this.syncOffline<T>(k, this.offline);
    const start: SyncCursors = typeof since === "number" ? { [k.accountId]: since } : since;
    const items: VaultItem<T>[] = [];
    const cursors: SyncCursors = {};
    // One row that does not decrypt (damaged, or written under a key this device no longer has)
    // must not hide every other item: it is left out and reported by id.
    const unreadable: { vault_id: string; id: string }[] = [];
    for (const v of k.vaults.values()) {
      let cursor = start[v.id] ?? 0;
      // ciphertext rows kept for an offline copy (emergency vaults are never kept)
      const keep = v.kind === "emergency" ? null : cursor === 0 ? new Map<string, OfflineRow>() : this.rowsComplete.has(v.id) ? this.rows.get(v.id)! : null;
      // live (id → revision) of the whole vault, when it can be known: from the start, or on top of
      // what this client already had at or after `cursor` (rows come back as they are now, so applying
      // one that was already counted changes nothing)
      const known = this.heads.get(v.id);
      const revs = cursor === 0 ? new Map<string, number>() : known && known.cursor >= cursor ? new Map(known.revs) : null;
      let manifest: unknown = null;
      for (;;) {
        const r = await this.call<{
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
        }>("GET", `/api/sync?since=${cursor}&vault=${encodeURIComponent(v.id)}&trash=1`);
        manifest = r.manifest ?? null;
        for (const it of r.items) {
          if (it.deleted) revs?.delete(it.id);
          else revs?.set(it.id, it.revision);
          let body: T | null = null;
          if (it.trashed && !it.deleted && it.wrapped_ik && it.body) {
            // in the trash: decrypted for the trash list, never kept in the offline copy
            keep?.delete(it.id);
            try {
              body = await decryptItem<T>(v.key, it.id, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body });
            } catch {
              body = null;
            }
            items.push({ vault_id: v.id, id: it.id, revision: it.revision, deleted: true, updated_at: it.updated_at, body, trashed: true, trashed_at: it.trashed_at ?? it.updated_at });
            continue;
          }
          if (!it.deleted && it.wrapped_ik && it.body) {
            try {
              body = await decryptItem<T>(v.key, it.id, it.revision, { wrapped_ik: it.wrapped_ik, body: it.body });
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
      await this.checkManifest(v, cursor, manifest, revs);
      if (revs && this.keys === k) this.heads.set(v.id, { cursor, revs });
      // stored only after the whole vault went through: a half-read vault is never kept
      if (keep && this.keys === k) {
        this.rows.set(v.id, keep);
        this.rowsComplete.set(v.id, cursor);
      }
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
    const res = await this.fetch(`${this.baseUrl}/api/attachments/${ref.id}?vault=${encodeURIComponent(v.id)}&item=${encodeURIComponent(itemId)}`, {
      method: "PUT",
      headers: h,
      body: blob,
    });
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
    const res = await this.fetch(`${this.baseUrl}/api/attachments/${ref.id}?vault=${encodeURIComponent(v.id)}`, { headers: h });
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
  private async checkManifest(v: VaultEntry, cursor: number, m: unknown, revs: Map<string, number> | null): Promise<void> {
    const known = this.heads.get(v.id);
    // this client already had rows up to a later seq
    if (known && known.cursor > cursor) throw this.rolledBack(v.id, "seq");
    const seen = (await this.manifestSeqs.get(v.id)) ?? 0;
    if (m == null) {
      // no manifest yet (a vault no new client wrote to, or an older server): fine until one was seen
      if (seen > 0) throw this.rolledBack(v.id, "missing");
      return;
    }
    if (!isManifest(m)) throw this.rolledBack(v.id, "mac");
    if (m.key_gen !== (v.keyGen ?? 0)) {
      // A personal vault's key never rotates. A shared vault's key was rotated and the member who did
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
    this.verified.set(v.id, { manifest: { ...m }, cursor });
    if (m.seq > seen) await this.manifestSeqs.set(v.id, m.seq);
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
    let manifest: unknown = null;
    for (;;) {
      const r = await this.call<{ cursor: number; has_more: boolean; manifest?: unknown; items: { id: string; revision: number; deleted: boolean }[] }>(
        "GET",
        `/api/sync?since=${cursor}&vault=${encodeURIComponent(v.id)}&trash=1`,
      );
      manifest = r.manifest ?? null;
      for (const it of r.items) {
        if (it.deleted) revs.delete(it.id);
        else revs.set(it.id, it.revision);
      }
      if (r.has_more && r.cursor <= cursor) throw new Error("sync did not advance");
      cursor = r.cursor;
      if (!r.has_more) break;
    }
    await this.checkManifest(v, cursor, manifest, revs);
    const head = { cursor, revs };
    if (this.keys === k) this.heads.set(v.id, head);
    return head;
  }

  /**
   * After a write: signs the vault as it now is and stores the manifest. Best effort — the write
   * already went through: a race with another device's write is retried, an older server (404) is
   * left alone, and the next write catches up. A rollback found while catching up is thrown, so a
   * client never signs over an older copy.
   */
  private async updateManifest(vaultId: string, change?: { id: string; revision: number | null; seq?: number }): Promise<void> {
    const k = this.keys;
    const v = k?.vaults.get(vaultId);
    if (!k || !v || v.role === "read" || v.kind === "emergency") return;
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        const known = this.heads.get(vaultId);
        let head: Head;
        if (attempt === 0 && known && change?.seq !== undefined && change.seq === known.cursor + 1) {
          // nobody else wrote in between: the list is the known one plus this change
          const revs = new Map(known.revs);
          if (change.revision === null) revs.delete(change.id);
          else revs.set(change.id, change.revision);
          head = { cursor: change.seq, revs };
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
  async importWithDuplicates(items: ExportItem[], mode: DuplicateMode, vaultId?: string): Promise<{ added: number; replaced: number; duplicates: number }> {
    const target = this.vaultKey(vaultId).id;
    const existing =
      mode === "keep"
        ? []
        : (await this.sync()).items
            .filter((i) => i.vault_id === target && !i.deleted && i.body)
            .map((i) => ({ vault_id: i.vault_id, id: i.id, revision: i.revision, body: i.body! }));
    const plan: ImportPlan = planImport(items, existing, mode);
    for (const r of plan.replace) await this.putItem(r.id, r.revision, r.body, r.vault_id);
    for (const b of plan.add) await this.putItem(newId(), 0, b, target);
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

  // ---------- recovery code ----------

  /**
   * Forgotten master password: the recovery code unwraps VK locally, the vault
   * is re-wrapped under a new password, and a NEW recovery code replaces the
   * used one. Every session is signed out; this client is then signed in.
   * Returns the new recovery code (show it once).
   */
  async recover(email: string, code: string, newPassword: string): Promise<{ recoveryCode: string; unlocked: boolean }> {
    const rak = toB64url(await deriveRecoveryAuthKey(code));
    this.token = null;
    const r = await this.call<{ account_id: string; recovery_wrapped_vk: string; kdf: KdfParams }>("POST", "/api/recovery/start", {
      email,
      rak,
    });
    const vk = await unwrapVaultKeyWithRecovery(code, r.recovery_wrapped_vk, r.account_id);
    const salt = newSalt();
    const mk = await deriveMasterKey(newPassword, salt, r.kdf);
    const next = newRecoveryCode();
    await this.call("POST", "/api/recovery/reset", {
      email,
      rak,
      new_salt: toB64url(salt),
      new_kdf: r.kdf,
      new_ak: toB64url(await deriveAuthKey(mk)),
      new_wrapped_vk: await wrapVaultKey(await deriveKek(mk), vk, r.account_id),
      new_recovery_wrapped_vk: await wrapVaultKeyForRecovery(next.code, vk, r.account_id),
      new_recovery_auth: toB64url(await deriveRecoveryAuthKey(next.code)),
    });
    mk.fill(0);
    vk.fill(0);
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
  async passkeyRegistrationOptions(email: string, password: string): Promise<PasskeyChallenge> {
    this.need();
    const ak = await this.authKeyOf(email, password);
    const ch = await this.call<PasskeyChallenge>("POST", "/api/passkeys/register/options", { ak: toB64url(ak) });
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

  listPasskeys(): Promise<{ passkeys: { id: string; created_at: number }[] }> {
    return this.call("GET", "/api/passkeys");
  }

  /** Removes a passkey. Asks for the master password again. */
  async deletePasskey(id: string, email: string, password: string): Promise<void> {
    const ak = await this.authKeyOf(email, password);
    await this.call("DELETE", `/api/passkeys/${encodeURIComponent(id)}`, { ak: toB64url(ak) });
  }

  /** Options for navigator.credentials.get, plus a PRF salt per allowed credential. */
  passkeyLoginOptions(email: string): Promise<PasskeyChallenge> {
    return this.call("POST", "/api/passkey/login/options", { email });
  }

  /**
   * Finishes a passkey sign-in. With a PRF output the vault is unlocked and
   * true is returned. Without one (authenticator lacks PRF) the session is
   * still created but the vault stays locked: unlock with the master password.
   */
  async loginWithPasskey(challengeId: string, credential: unknown, prf: Uint8Array | null): Promise<boolean> {
    this.lock();
    this.token = null;
    const r = await this.call<{ token: string; account_id: string; wrapped_vk: string; kdf: KdfParams }>("POST", "/api/passkey/login", {
      challenge_id: challengeId,
      credential,
    });
    this.token = r.token;
    if (!prf) return false;
    const vk = await unwrapVaultKeyWithPasskey(prf, r.wrapped_vk, r.account_id);
    await this.openVaults(r.account_id, null, vk, r.kdf);
    return true;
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

  /** Whether the account's own address is proven; unproven accounts are removed at `verifyBy`. */
  async emailStatus(): Promise<{ verified: boolean; verifyBy: number | null }> {
    const r = await this.call<{ email_verified?: boolean; email_verify_by?: number }>("GET", "/api/account");
    return { verified: r.email_verified !== false, verifyBy: r.email_verify_by ?? null };
  }

  /** Mails the account's confirmation link again (at most once a minute). */
  async resendEmailLink(): Promise<void> {
    await this.call("POST", "/api/account/email/resend");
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

interface VaultsResponse {
  public_key: string | null;
  wrapped_private_key: string | null;
  vaults: { id: string; kind: "personal" | "shared"; key_gen?: number; role: VaultRole; wrapped_vault_key: string | null }[];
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
