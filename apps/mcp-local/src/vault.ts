// The unlocked vault, held only in this process's memory.
import { ApiError, CapClient, DeviceKeyRequired, type DeviceKeyStore, type ItemBody, type ItemKind, type SyncCursors, type VaultItem, applySync, itemKey, itemKind, itemSummary } from "@cap/core";
import { TorUnavailable } from "@cap/core/tor";

export interface Session {
  server: string;
  email: string;
  token: string;
  /** Device keys kept by `cap login` (read only here). */
  deviceKeys?: DeviceKeyStore;
  /** How requests reach the server: torFetch() for `--tor` / CAP_TOR=1 / a session that logged in through Tor (v0.40). */
  fetch?: typeof fetch;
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

  get unlocked(): boolean {
    return this.client !== null;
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
    this.client?.lock();
    this.client = null;
    this.items.clear();
    this.cursors = {};
  }

  /** Verifier for the confirmation page: returns null on success, else a message for the user. */
  async tryUnlock(password: string): Promise<string | null> {
    const c = new CapClient(this.session.server, this.session.token);
    c.deviceKeys = this.session.deviceKeys ?? null;
    if (this.session.fetch) c.fetch = this.session.fetch;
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
    const c = new CapClient(this.session.server, this.session.token);
    c.deviceKeys = this.session.deviceKeys ?? null;
    if (this.session.fetch) c.fetch = this.session.fetch;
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

  async create(id: string, body: ItemBody): Promise<void> {
    await this.need().putItem(id, 0, body);
    await this.all();
  }
}

async function unlockError(c: CapClient, email: string, password: string): Promise<string | null> {
  try {
    await c.unlock(email, password);
    return null;
  } catch (e) {
    c.lock();
    if (e instanceof DeviceKeyRequired) return "This account uses a device key. Run `cap login` on this computer once and enter it there.";
    if ((e as Error).message === "decryption failed") return "Wrong master password.";
    if (e instanceof ApiError && e.status === 401) return "The saved session has expired. Run `cap login` again.";
    // --tor never falls back to a direct connection: say why nothing was sent
    if (e instanceof TorUnavailable) return "Could not reach Tor (this MCP was started with --tor or the session logged in through Tor). Start Tor or Tor Browser and try again.";
    return "Could not reach the vault server.";
  }
}

/** An error whose message is safe to show to the AI. */
export class UserError extends Error {}
