// The unlocked vault, held only in this process's memory.
import { timingSafeEqual } from "node:crypto";
import { ApiError, type ApprovalAnswer, type ApprovalKeys, type ApprovalRequest, CapClient, DeviceKeyRequired, KeyOnlyRequired, type DeviceKeyStore, type ItemBody, type ItemKind, type SyncCursors, type VaultInfo, type VaultItem, applySync, itemKey, itemKind, itemSummary } from "@cap/core";
import { TorUnavailable } from "@cap/core/tor";

export interface Session {
  server: string;
  email: string;
  token: string;
  /** Device keys kept by `cap login` (read only here). */
  deviceKeys?: DeviceKeyStore;
  /** How requests reach the server: torFetch() for `--tor` / CAP_TOR=1 / a session that logged in through Tor (v0.40). */
  fetch?: typeof fetch;
  /** The key `cap login` bound the session to (監査 T-59, from the OS credential store); absent for an unbound session. */
  sessionKey?: Promise<CryptoKeyPair | null>;
  /**
   * A service account token (CAP_SERVICE_TOKEN, v1.1). The vault then opens by itself with it:
   * no master password, no confirmation page, and only the shared vaults the token was given.
   * `token` and `email` are not used.
   */
  serviceToken?: string;
}

/** Fields that are secret: never part of metadata, only via `fill` / approved `reveal`. */
export const SECRET_FIELDS = ["password", "notes", "totp", "card_number", "card_cvc", "ssh_private_key", "env_vars"] as const;
/** Fields `fill` / `reveal` may disclose. */
export const DISCLOSABLE_FIELDS = ["password", "username", "notes", "totp"] as const;
export type DisclosableField = (typeof DISCLOSABLE_FIELDS)[number];

export interface ItemMeta {
  id: string;
  title: string;
  /** login, card, address or note (v0.16) */
  kind: ItemKind;
  /** one safe line: username, "Visa •••• 4242 12/29", "Kyoto, Japan" or "Secure note" */
  summary: string;
  username: string | null;
  url: string | null;
  updated: string;
  has_password: boolean;
  tags: string[];
}

const str = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

export function tagsOf(b: ItemBody): string[] {
  return Array.isArray(b.tags) ? b.tags.filter((t): t is string => typeof t === "string") : [];
}

/** `ai: "never"` (or tag "ai:never") hides an item from every AI tool. */
export function isAiNever(b: ItemBody): boolean {
  if (typeof b.ai === "string" && b.ai.trim().toLowerCase() === "never") return true;
  return tagsOf(b).some((t) => t.trim().toLowerCase() === "ai:never");
}

/**
 * The id the AI sees: the bare item id in the personal vault, "<vault id>/<item id>"
 * elsewhere. A bare id never reaches into a shared vault, so a co-member cannot
 * shadow one of your items by writing an item with the same id.
 */
export function refOf(it: VaultItem, personalVaultId: string | null): string {
  return it.vault_id === personalVaultId ? it.id : itemKey(it);
}

export function metaOf(it: VaultItem, personalVaultId: string | null = it.vault_id): ItemMeta {
  const b = it.body!;
  return {
    id: refOf(it, personalVaultId),
    title: str(b.title) ?? "(untitled)",
    kind: itemKind(b),
    summary: itemSummary(b),
    username: str(b.username),
    url: str(b.url),
    updated: new Date(it.updated_at).toISOString(),
    has_password: str(b.password) !== null,
    tags: tagsOf(b),
  };
}

export class Vault {
  private client: CapClient | null = null;
  private items = new Map<string, VaultItem>();
  private cursors: SyncCursors = {};
  private lastActivity = 0;
  /** Bumped by every lock(): a request that started before it must not bring anything back. */
  private epoch = 0;

  private readonly session: Session;
  private readonly now: () => number;
  readonly idleMs: number;

  constructor(session: Session, now: () => number, idleMs: number) {
    this.session = session;
    this.now = now;
    this.idleMs = idleMs;
  }

  get email() {
    return this.session.email;
  }
  get server() {
    return this.session.server;
  }

  /** Whether this vault runs on the given saved token (false after a new `cap login`). */
  sameToken(token: string): boolean {
    return this.session.token === token;
  }

  get unlocked(): boolean {
    return this.client !== null;
  }

  /** Signed in with a service account token: the vaults it was given open without a person. */
  get isService(): boolean {
    return this.session.serviceToken !== undefined;
  }

  /** A service account opens by itself (again after the idle lock); a person unlocks on the local page. */
  async ensure(): Promise<void> {
    if (this.client || !this.session.serviceToken) return;
    // Calls that arrive together share one sign-in: a second one would replace the client under the first.
    this.signingIn ??= this.signInService(this.session.serviceToken).finally(() => {
      this.signingIn = null;
    });
    return this.signingIn;
  }

  private signingIn: Promise<void> | null = null;

  private async signInService(token: string): Promise<void> {
    const c = await this.newClient();
    const epoch = this.epoch;
    try {
      await c.loginService(token);
    } catch (e) {
      c.lock();
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) throw new UserError("the service account token was refused: it may be revoked or expired");
      if (e instanceof TorUnavailable) throw new UserError("Could not reach Tor. Start Tor or Tor Browser and try again.");
      if (e instanceof ApiError || (e as Error).name === "TypeError") throw new UserError(serverRefusal(e));
      throw new UserError(`the service account could not sign in: ${(e as Error).message}`);
    }
    if (epoch !== this.epoch) {
      c.lock();
      throw new UserError("vault is locked: call the `unlock` tool first");
    }
    this.client = c;
    this.lastActivity = this.now();
  }

  /** Vaults that can be opened, with this account's role in each. */
  vaults(): VaultInfo[] {
    return this.need().vaults();
  }

  /** The vault a new item goes to: the one named (must be writable), else the default. */
  writableVault(vaultId?: string): string | undefined {
    if (vaultId === undefined) {
      if (!this.isService) return undefined;
      const v = this.vaults().find((x) => x.kind === "shared" && x.role !== "read");
      if (!v) throw new UserError("this service account may only read: no vault it may write to");
      return v.id;
    }
    this.checkWrite(vaultId);
    return vaultId;
  }

  /** Throws unless this account may change items in the vault. */
  checkWrite(vaultId: string) {
    const v = this.vaults().find((x) => x.id === vaultId);
    if (!v) throw new UserError("unknown vault");
    if (v.role === "read" || v.kind === "emergency") throw new UserError("this vault is read only for this account");
  }

  /** Milliseconds until the idle lock, or null when locked. */
  locksIn(): number | null {
    return this.client ? Math.max(0, this.lastActivity + this.idleMs - this.now()) : null;
  }

  /** Lock if idle for too long. Returns true when it locked now. */
  checkIdle(): boolean {
    if (this.client && this.now() - this.lastActivity >= this.idleMs) {
      this.lock();
      return true;
    }
    return false;
  }

  touch() {
    if (this.client) this.lastActivity = this.now();
  }

  lock() {
    this.epoch++;
    const c = this.client;
    // A service account signs in again on its next use: end this session on the server too.
    if (c && this.isService) void c.logout().catch(() => {}).finally(() => c.lock());
    else c?.lock();
    this.client = null;
    this.items.clear();
    this.cursors = {};
  }

  /** A client on the kept session, signing with the key it was bound to (監査 T-59). */
  private async newClient(): Promise<CapClient> {
    const c = new CapClient(this.session.server, this.session.token);
    c.deviceKeys = this.session.deviceKeys ?? null;
    // the token is the one `cap login` saved, shared with the command line: keep it (ASVS V7.2.4, #1476)
    c.renewOnUnlock = false;
    if (this.session.fetch) c.fetch = this.session.fetch;
    if (this.session.sessionKey) c.sessionKey = await this.session.sessionKey;
    return c;
  }

  /**
   * #3362: whether the server still takes the saved session — one light GET /api/account on a locked client.
   * "unknown" when the server could not be asked (no network, Tor down): the caller then goes on as before.
   */
  async sessionState(): Promise<"ok" | "expired" | "unknown"> {
    if (this.isService) return "unknown";
    let c: CapClient | null = null;
    try {
      c = await this.newClient();
      await c.accountStatus();
      return "ok";
    } catch (e) {
      return e instanceof ApiError && e.status === 401 ? "expired" : "unknown";
    } finally {
      c?.lock();
    }
  }

  /** A locked client on the kept session, to ask the owner's phone (#2697). */
  approvalClient(): Promise<CapClient> {
    return this.newClient();
  }

  /** Open with the keys the owner's phone sealed to this computer (#2697): no master password here. */
  async unlockWithKeys(keys: ApprovalKeys): Promise<string | null> {
    const c = await this.newClient();
    const epoch = this.epoch;
    try {
      await c.unlockWithApproval(keys);
    } catch (e) {
      c.lock();
      if (e instanceof ApiError && e.status === 401) return SESSION_EXPIRED;
      return `The phone's approval did not open the vault: ${(e as Error).message}`;
    }
    if (epoch !== this.epoch) {
      c.lock();
      return "The vault was locked meanwhile. Ask your assistant to start again.";
    }
    this.lock();
    this.client = c;
    this.lastActivity = this.now();
    return null;
  }

  /** Whether a phone's fill approval was made with this vault's key (#2697). */
  async approvalTagOk(id: string, request: ApprovalRequest, answer: ApprovalAnswer): Promise<boolean> {
    return this.need().checkApprovalTag(id, request, answer);
  }

  /** Verifier for the confirmation page: returns null on success, else a message for the user. */
  async tryUnlock(password: string): Promise<string | null> {
    const c = await this.newClient();
    const epoch = this.epoch;
    const err = await unlockError(c, this.session.email, password);
    if (err) return err;
    if (epoch !== this.epoch) {
      // Locked (or the request was cancelled) while the password was being checked.
      c.lock();
      return "The vault was locked meanwhile. Ask your assistant to start again.";
    }
    this.lock();
    this.client = c;
    this.lastActivity = this.now();
    return null;
  }

  /** Re-checks the master password without touching the unlocked state (reveal approval). */
  async checkPassword(password: string): Promise<string | null> {
    const c = await this.newClient();
    const err = await unlockError(c, this.session.email, password);
    const same = !err && c.accountId === this.client?.accountId;
    c.lock();
    if (err) return err;
    return same ? null : "This password belongs to a different account.";
  }

  private need(): CapClient {
    if (!this.client) throw new UserError("vault is locked: call the `unlock` tool first");
    return this.client;
  }

  /** All live items (including ai:never ones — callers must filter). */
  async all(): Promise<VaultItem[]> {
    await this.ensure();
    const c = this.need();
    const epoch = this.epoch;
    const { items, cursors } = await c.sync<ItemBody>(this.cursors);
    if (epoch !== this.epoch || this.client !== c) throw new UserError("vault is locked: call the `unlock` tool first");
    applySync(this.items, items);
    this.cursors = cursors;
    return [...this.items.values()];
  }

  /** Live items the AI may see. */
  async visible(): Promise<VaultItem[]> {
    return (await this.all()).filter((it) => !isAiNever(it.body!));
  }

  /** A visible item by id. ai:never and missing items give the same error. */
  async get(id: string): Promise<VaultItem> {
    await this.all();
    const key = id.includes("/") ? id : `${this.need().personalVaultId}/${id}`;
    const it = this.items.get(key);
    if (it && (!it.body || isAiNever(it.body))) throw new UserError("item not found");
    if (!it) throw new UserError("item not found");
    return it;
  }

  /** The personal vault's id: items in it are shown with their bare id (see refOf). */
  get personalVaultId(): string | null {
    return this.client?.personalVaultId ?? null;
  }

  async create(id: string, body: ItemBody, vaultId?: string): Promise<string> {
    await this.ensure();
    const vid = this.writableVault(vaultId);
    await this.need().putItem(id, 0, body, vid);
    const items = await this.all();
    const it = items.find((x) => x.id === id && (vid === undefined || x.vault_id === vid));
    return it ? refOf(it, this.personalVaultId) : id;
  }

  /** Replaces an item's body (the caller merged the change into the current body). */
  async update(it: VaultItem, body: ItemBody): Promise<void> {
    this.checkWrite(it.vault_id);
    await this.need().putItem(it.id, it.revision, body, it.vault_id);
    await this.all();
  }

  /** Moves an item to the trash (restorable for 30 days in the app); never deletes for good (#4298). */
  async trash(it: VaultItem): Promise<void> {
    this.checkWrite(it.vault_id);
    await this.need().trashItem(it.id, it.revision, it.body, it.vault_id);
    await this.all();
  }

  /**
   * Verifier for a service account's delete page (#4298): the person pastes the token this MCP runs on.
   * Compared in constant time (same length first, as confirm.ts does). Returns null when it is the same token.
   */
  checkServiceToken(typed: string): string | null {
    const own = this.session.serviceToken;
    if (own === undefined) return "This sign-in is not a service account.";
    const have = Buffer.from(typed.trim());
    const want = Buffer.from(own);
    return have.length === want.length && timingSafeEqual(have, want) ? null : "This is not the token this assistant runs on.";
  }
}

async function unlockError(c: CapClient, email: string, password: string): Promise<string | null> {
  try {
    await c.unlock(email, password);
    // #3353: the unlock no longer waits for a due rotation of a shared vault: done here, as before (best effort)
    await c.rotateDue();
    return null;
  } catch (e) {
    c.lock();
    if (e instanceof KeyOnlyRequired) return "This account opens only with a security key. Open it with your security key in the web vault or the app; this MCP cannot.";
    if (e instanceof DeviceKeyRequired) return "This account uses a device key. Run `cap login` on this computer once and enter it there.";
    if ((e as Error).message === "decryption failed") return "Wrong master password.";
    // --tor never falls back to a direct connection: say why nothing was sent
    if (e instanceof TorUnavailable) return "Could not reach Tor (this MCP was started with --tor or the session logged in through Tor). Start Tor or Tor Browser and try again.";
    return serverRefusal(e);
  }
}

/** #3362: the one line for a session the server no longer takes (12 hours unused, or 7 days at most). */
export const SESSION_EXPIRED = "The saved sign-in has expired (it ends after 12 hours unused, or 7 days at most). Run `cap login` in a terminal, then ask again.";

/** #3362: a refusal says the server's word (403 "read-only member"), not "could not reach"; only a failed request says that. */
export function serverRefusal(e: unknown): string {
  if (e instanceof ApiError) {
    const word = e.message.slice(String(e.status).length + 1);
    if (e.status === 401) return SESSION_EXPIRED;
    return `The vault server refused (${e.status}${word ? ` ${word}` : ""}).`;
  }
  return "Could not reach the vault server. Check the network and try again.";
}

/** An error whose message is safe to show to the AI. */
export class UserError extends Error {}
