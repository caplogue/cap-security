// Node only (CLI and local MCP). Audit T-32: the session token and device keys
// live in the OS credential store, never in a plain file.
//
//   Windows  Credential Manager (DPAPI)
//   macOS    Keychain
//   Linux    Secret Service (GNOME Keyring, KWallet …) — pinned: the kernel
//            keyring would lose them on reboot, and a file would be plaintext
//
// ~/.cap/session.json keeps only {server, email, tor}. ~/.cap/devicekeys.json is
// no longer written. When the credential store cannot be used, saving is refused
// with the reason; nothing falls back to a plain file.
//
// Older versions wrote the token into session.json and the device keys into
// devicekeys.json. migrateLegacy() moves them into the store and removes them
// from the files only after reading them back from the store.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import type { DeviceKeyStore } from "./devicekey.ts";

export const SECURE_SERVICE = "CAP SECURITY";

/** The credential store, reduced to what CAP needs. Tests inject a memory one. */
export interface SecretBackend {
  get(account: string): string | null;
  set(account: string, value: string): void;
  delete(account: string): void;
}

/** The OS credential store cannot be used here; the message says why and what to do. */
export class SecureStoreUnavailable extends Error {
  constructor(reason: string) {
    super(
      `the OS credential store is not available (${reason}). CAP SECURITY does not keep the session token or device keys in a plain file; ` +
        "on Linux start a Secret Service (for example gnome-keyring-daemon) in this session and try again",
    );
    this.name = "SecureStoreUnavailable";
  }
}

type KeyringEntry = { getPassword(): string | null; setPassword(p: string): void; deletePassword(): boolean };
type KeyringModule = { Entry: new (service: string, account: string, opts?: { linux?: { store?: string } }) => KeyringEntry };

/** The real store, through @napi-rs/keyring (loaded on first use). */
export function keyringBackend(service = SECURE_SERVICE): SecretBackend {
  let mod: KeyringModule | null = null;
  const entry = (account: string): KeyringEntry => {
    try {
      mod ??= createRequire(import.meta.url)("@napi-rs/keyring") as KeyringModule;
      return new mod.Entry(service, account, { linux: { store: "secret-service" } });
    } catch (e) {
      throw new SecureStoreUnavailable((e as Error).message);
    }
  };
  const wrap = <T>(f: () => T): T => {
    try {
      return f();
    } catch (e) {
      if (e instanceof SecureStoreUnavailable) throw e;
      throw new SecureStoreUnavailable((e as Error).message);
    }
  };
  return {
    get: (a) => wrap(() => entry(a).getPassword()),
    set: (a, v) => wrap(() => entry(a).setPassword(v)),
    delete: (a) => void wrap(() => entry(a).deletePassword()),
  };
}

/** What ~/.cap/session.json holds (plus the token, which comes from the store). */
export interface StoredSession {
  server: string;
  email: string;
  token: string;
  tor?: true;
  /**
   * The private key the session is bound to (監査 T-59, proof.ts sessionKeyToStore), kept in the store
   * next to the token. Absent for a session made before binding (the server accepts it while
   * SESSION_BINDING=optional).
   */
  proof?: string;
}

const norm = (email: string) => email.trim().toLowerCase();
const TOKEN_ACCOUNT = "session-token";
const PROOF_ACCOUNT = "session-proof";
const dkAccount = (email: string) => `device-key|${norm(email)}`;
const machineAccount = (id: string) => `machine-token|${id}`;

export interface CapStoreOptions {
  /** ~/.cap */
  dir: string;
  backend?: SecretBackend;
  /** where to say that an old file was left as is (never a secret) */
  warn?: (msg: string) => void;
}

export interface CapStore {
  readonly sessionFile: string;
  /** The saved session with its token from the store, or null. */
  load(): StoredSession | null;
  /** Token to the store, the rest to session.json. Throws SecureStoreUnavailable (nothing written). */
  save(s: StoredSession): void;
  /** Removes session.json and the token. */
  remove(): void;
  /** Device keys per account email, in the store. */
  deviceKeys: DeviceKeyStore;
  /** #1628: machine keys (their capsa_ tokens) made on this computer, by machine id, in the store. */
  machineTokens: { get(id: string): string | null; set(id: string, token: string): void; remove(id: string): void };
  /** Moves a token in session.json and devicekeys.json into the store. Returns what moved. */
  migrateLegacy(): { token: boolean; deviceKeys: number };
}

export function capStore(o: CapStoreOptions): CapStore {
  const backend = o.backend ?? keyringBackend();
  const sessionFile = join(o.dir, "session.json");
  const legacyDkFile = join(o.dir, "devicekeys.json");
  const warnSink = o.warn ?? (() => {});
  let warned = false;
  const warn = (m: string) => {
    if (warned) return;
    warned = true;
    warnSink(m);
  };

  const readJson = <T>(file: string): T | null => {
    try {
      return JSON.parse(readFileSync(file, "utf8")) as T;
    } catch {
      return null;
    }
  };
  const writeSessionFile = (s: { server: string; email: string; tor?: true }) => {
    mkdirSync(o.dir, { recursive: true, mode: 0o700 });
    writeFileSync(sessionFile, JSON.stringify({ server: s.server, email: s.email, ...(s.tor ? { tor: true } : {}) }, null, 2), { mode: 0o600 });
  };
  /** set, then read back: a store that silently dropped the value must not cost the user their token */
  const put = (account: string, value: string) => {
    backend.set(account, value);
    if (backend.get(account) !== value) throw new SecureStoreUnavailable("the value could not be read back");
  };

  const store: CapStore = {
    sessionFile,
    load() {
      const f = readJson<{ server?: unknown; email?: unknown; token?: unknown; tor?: unknown }>(sessionFile);
      if (!f || typeof f.server !== "string" || typeof f.email !== "string") return null;
      let token: string | null = null;
      try {
        token = backend.get(TOKEN_ACCOUNT);
      } catch (e) {
        if (!(e instanceof SecureStoreUnavailable) || typeof f.token !== "string") throw e;
      }
      // an old session.json whose token could not be moved yet (store unavailable): read it, never write one
      if (!token && typeof f.token === "string") {
        warn(`${sessionFile} still holds a token from an older version; it is moved to the OS credential store at the next \`cap\` command that can reach the store`);
        token = f.token;
      }
      if (!token) return null;
      let proof: string | null = null;
      try {
        proof = backend.get(PROOF_ACCOUNT);
      } catch (e) {
        if (!(e instanceof SecureStoreUnavailable)) throw e;
      }
      return { server: f.server, email: f.email, token, ...(f.tor === true ? { tor: true as const } : {}), ...(proof ? { proof } : {}) };
    },
    save(s) {
      // the key first: a token saved without the key it is bound to would be refused by the server
      if (s.proof) put(PROOF_ACCOUNT, s.proof);
      else {
        try {
          backend.delete(PROOF_ACCOUNT); // a key left from an earlier bound session
        } catch {
          /* nothing stored (the OS store throws on a missing entry) */
        }
      }
      put(TOKEN_ACCOUNT, s.token);
      writeSessionFile(s);
    },
    remove() {
      rmSync(sessionFile, { force: true });
      try {
        backend.delete(PROOF_ACCOUNT);
      } catch {
        /* an unbound session has none */
      }
      try {
        backend.delete(TOKEN_ACCOUNT);
      } catch {
        /* nothing stored, or no store: the file is gone either way */
      }
    },
    deviceKeys: {
      get: (email) => backend.get(dkAccount(email)),
      set: (email, key) => put(dkAccount(email), key),
      remove: (email) => backend.delete(dkAccount(email)),
    },
    machineTokens: {
      get: (id) => backend.get(machineAccount(id)),
      set: (id, token) => put(machineAccount(id), token),
      remove: (id) => {
        try {
          backend.delete(machineAccount(id));
        } catch {
          /* nothing stored */
        }
      },
    },
    migrateLegacy() {
      const moved = { token: false, deviceKeys: 0 };
      const f = readJson<{ server?: unknown; email?: unknown; token?: unknown; tor?: unknown }>(sessionFile);
      if (f && typeof f.token === "string" && typeof f.server === "string" && typeof f.email === "string") {
        put(TOKEN_ACCOUNT, f.token);
        writeSessionFile({ server: f.server, email: f.email, ...(f.tor === true ? { tor: true as const } : {}) });
        moved.token = true;
      }
      const dk = readJson<Record<string, unknown>>(legacyDkFile);
      if (dk) {
        for (const [email, key] of Object.entries(dk)) {
          if (typeof key !== "string") continue;
          put(dkAccount(email), key);
          moved.deviceKeys++;
        }
        rmSync(legacyDkFile, { force: true });
      }
      return moved;
    },
  };
  return store;
}

/** A store in memory, for tests. `unavailable` makes every call throw like a machine without a store. */
export function memoryBackend(o: { unavailable?: string } = {}): SecretBackend & { values: Map<string, string> } {
  const values = new Map<string, string>();
  const check = () => {
    if (o.unavailable) throw new SecureStoreUnavailable(o.unavailable);
  };
  return {
    values,
    get: (a) => (check(), values.get(a) ?? null),
    set: (a, v) => void (check(), values.set(a, v)),
    delete: (a) => void (check(), values.delete(a)),
  };
}
