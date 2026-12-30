// #5169: a vault that stays open on its device, and opens again with a 4-digit passcode.
//
// One module for the extension, the web vault and the apps around it. What is kept, in IndexedDB only:
//   wrap    an AES-GCM key made with extractable:false (usable here, never readable)
//   record  per server and account: the session token, the session's key pair (its private half cannot be read out)
//           and either `open` (the open session) or, while locked with a passcode, `locked`
// The master password, and the authentication key made from it, are never kept: changing the password after a
// restart asks for it again (#5431: on the page that changes it, CapClient.passwordAgain; no lock needed).
//
// Locked with a passcode: `locked` is the session sealed under a key made from the four digits AND 32 bytes that
// only the server holds. The server gives them for the right digits and drops them after five wrong tries in a
// row, so a copy of this storage does not let anyone try the 10,000 passcodes. The digits are never sent: the
// server sees HKDF(digits, a random salt of this device).
//
// Accounts that open only with a security key keep nothing here (their app must call forget()).
//
// #5221, what closes the gaps a copy of this storage, a device clock and a second page left:
//   - every right passcode makes the server replace its half and the passcode's id (`next`): a copy taken before
//     opens nothing afterwards and cannot use up the owner's tries
//   - `seen` is the latest time this record was written or read: a clock set back before it does not bring an
//     expired copy back to life, and touch() does not move a deadline that has passed
//   - `gen` counts the locks of this account on this device (kept beside the record, so it outlives it): a page
//     whose open session is from before a lock elsewhere cannot write the open copy back (save answers false)
//   - a new sign-in tells the server to end the session kept before it, and a lock that keeps nothing gives the
//     session its usual lifetime back
import { ApiError, type CapClient, type KeptSession } from "./client.ts";
import { fromB64url, toB64url } from "./encoding.ts";

/** Values are stored by structured clone: CryptoKey objects stay CryptoKey objects. */
export interface QuickStore {
  get(id: string): Promise<unknown>;
  set(id: string, value: unknown): Promise<void>;
  del(id: string): Promise<void>;
}

interface Sealed {
  iv: string;
  ct: string;
}

interface QuickRecord {
  v: 1;
  token: Sealed;
  proof: CryptoKeyPair;
  /** the vault counts as locked from this time on; null: it stays open */
  until: number | null;
  open?: Sealed;
  locked?: Sealed;
  /** the server answered the request to keep this token's session; without it the next save asks again */
  kept?: true;
  /** kw: the passcode's key sealed under the vault key, so every lock can seal again without the digits */
  pin?: { id: string; salt: string; kw: Sealed };
  /** the latest time (this device's clock) the record was written or read: time does not go back before it */
  seen?: number;
}

export type QuickState = "open" | "passcode" | "none";
export type PasscodeResult = { ok: true } | { ok: false; left: number };

export const PASSCODE = /^\d{4}$/;
const WRAP = "wrap";
const enc = new TextEncoder();
const dec = new TextDecoder();
type Buf = Uint8Array<ArrayBuffer>;
const random = (n: number): Buf => crypto.getRandomValues(new Uint8Array(n));
const buf = (u: Uint8Array): Buf => new Uint8Array(u);

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Buf> {
  const k = await crypto.subtle.importKey("raw", buf(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: buf(salt), info: enc.encode(info) }, k, 256));
}
const aes = (raw: Uint8Array) => crypto.subtle.importKey("raw", buf(raw), "AES-GCM", false, ["encrypt", "decrypt"]);

async function seal(key: CryptoKey, ad: string, text: string): Promise<Sealed> {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(ad) }, key, enc.encode(text));
  return { iv: toB64url(iv), ct: toB64url(new Uint8Array(ct)) };
}
/** throws when the key or the place (`ad`) is not the one it was sealed with */
async function unseal(key: CryptoKey, ad: string, s: Sealed): Promise<string> {
  return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf(fromB64url(s.iv)), additionalData: enc.encode(ad) }, key, buf(fromB64url(s.ct))));
}

export const quickSlot = (server: string, email: string) => `${server} ${email.trim().toLowerCase()}`;

export class QuickLock {
  /** Everything runs one after another: a save under way when the vault locks must not write the open copy back. */
  private queue: Promise<unknown> = Promise.resolve();
  private readonly store: QuickStore;
  private readonly client: CapClient;
  private readonly ad: string;
  /** The lock count this page's open session belongs to; null until it reads or writes the record. */
  private gen: number | null = null;
  /** The token of the session this page last kept or opened from the record (what `gen` was read for). */
  private tok: string | null = null;

  constructor(store: QuickStore, client: CapClient, slot: string) {
    this.store = store;
    this.client = client;
    this.ad = `cap-quick ${slot}`;
  }

  private run<T>(f: () => Promise<T>): Promise<T> {
    const p = this.queue.then(f, f);
    this.queue = p.catch(() => {});
    return p;
  }

  private async wrap(): Promise<CryptoKey> {
    const have = await this.store.get(WRAP);
    if (have) return have as CryptoKey;
    const k = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await this.store.set(WRAP, k);
    // two pages may start at the same moment: the one that is stored counts
    return (await this.store.get(WRAP)) as CryptoKey;
  }

  /** How often this account was locked on this device (kept beside the record: a dropped record does not reset it). */
  private async genNow(): Promise<number> {
    const n = await this.store.get(`${this.ad} gen`);
    return typeof n === "number" && Number.isFinite(n) ? n : 0;
  }
  /** A lock: every other page's open session is now from before it. */
  private async bump(): Promise<void> {
    this.gen = (await this.genNow()) + 1;
    await this.store.set(`${this.ad} gen`, this.gen);
  }
  /** This page's session is from before a lock made elsewhere: it may not write. */
  private async stale(): Promise<boolean> {
    return this.gen !== null && this.gen !== (await this.genNow());
  }
  /** The time that counts: never before the last time the record was touched (a clock set back). */
  private static at(r: QuickRecord | null, now: number): number {
    return Math.max(now, r?.seen ?? 0);
  }
  private static expired(r: QuickRecord, at: number): boolean {
    return r.until !== null && r.until <= at;
  }

  private async read(): Promise<QuickRecord | null> {
    const r = (await this.store.get(this.ad)) as QuickRecord | undefined;
    return r && r.v === 1 && r.proof?.privateKey ? r : null;
  }

  /** The open session without the key made from the master password; null when it must not be kept. */
  private snapshot(): KeptSession | null {
    const s = this.client.exportSession();
    return s?.bound && this.client.sessionKey ? { ...s, ak: null } : null;
  }

  private async pinKey(rec: QuickRecord, vk: string): Promise<CryptoKey | null> {
    if (!rec.pin) return null;
    try {
      return await aes(fromB64url(await unseal(await aes(await hkdf(fromB64url(vk), fromB64url(rec.pin.salt), "cap-quick vault")), this.ad, rec.pin.kw)));
    } catch {
      return null;
    }
  }

  /**
   * Keeps the open session (after every unlock and sync). `until`: when it locks by itself, null for never.
   * False: nothing was written, because the vault was locked from another page since this one opened it
   * (#5221: that page must lock too, it may not put the open copy back).
   * Null: nothing was written, because this session cannot be kept (the offline copy, a session without a
   * device key): the page stays open (#5133: it was told to lock right after the offline copy was opened).
   */
  save(until: number | null, now = Date.now()): Promise<boolean | null> {
    const s = this.snapshot();
    const proof = this.client.sessionKey;
    return this.run(async () => {
      if (!s || !proof) return null;
      const wrap = await this.wrap();
      const old = await this.read();
      const before = old ? await unseal(wrap, `${this.ad} token`, old.token).catch(() => null) : null;
      // the session this page already had, and a lock elsewhere since: not written. Another token is a new sign-in
      // (the master password or a passkey was given since), and a page that never read the record starts anew.
      if (s.token === this.tok && (await this.stale())) return false;
      this.gen = await this.genNow();
      this.tok = s.token;
      // a passcode made for another vault key (the account was recovered meanwhile) could never seal this session
      const pin = old?.pin && (await this.pinKey(old, s.vk)) ? old.pin : null;
      const kept = before === s.token && old?.kept === true;
      const rec: QuickRecord = {
        v: 1,
        token: await seal(wrap, `${this.ad} token`, s.token),
        proof,
        until,
        open: await seal(wrap, `${this.ad} open`, JSON.stringify(s)),
        seen: QuickLock.at(old, now),
        ...(pin ? { pin } : {}),
        ...(kept ? { kept } : {}),
      };
      await this.store.set(this.ad, rec);
      // another page locked between the check and the write: what was just written is sealed again, or dropped
      if (await this.stale()) {
        await this.sealLocked(rec, s);
        return false;
      }
      if (old?.pin && !pin) await this.dropPin(old.pin.id);
      if (kept) return true;
      // a session kept on its device lives while the device is in use; a server without this ends it as before.
      // `old`: the session this device kept until now is over (#5221: it would live on for 90 days unused).
      // No answer (no network, a server error): the next save asks again.
      const answered = await this.client.request("POST", "/api/session/keep", { keep: true, ...(before && before !== s.token ? { old: before } : {}) }).then(
        () => true,
        (e: unknown) => e instanceof ApiError && e.status < 500 && e.status !== 429,
      );
      if (answered && !(await this.stale())) {
        const cur = await this.read();
        // only the record written above: a lock or a passcode set meanwhile wrote its own
        if (cur?.open && cur.token.ct === rec.token.ct) await this.store.set(this.ad, { ...cur, kept: true } satisfies QuickRecord);
      }
      return true;
    });
  }

  /** Moves the time it locks by itself. */
  touch(until: number | null, now = Date.now()): Promise<void> {
    return this.run(async () => {
      const r = await this.read();
      if (!r?.open || r.until === until) return;
      // #5221: a deadline that has passed is not moved (the lock is due), and a page from before a lock moves nothing
      const at = QuickLock.at(r, now);
      if (QuickLock.expired(r, at) || (await this.stale())) return;
      await this.store.set(this.ad, { ...r, until, seen: at });
    });
  }

  /**
   * While the app runs (#5221): seals or drops the open copy once its time has passed, without waiting for the next
   * start. True: it was past its time (the caller locks the client too).
   */
  expire(now = Date.now()): Promise<boolean> {
    return this.run(async () => {
      const r = await this.read();
      if (!r?.open || !QuickLock.expired(r, QuickLock.at(r, now))) return false;
      await this.bump();
      try {
        await this.sealLocked(r, JSON.parse(await unseal(await this.wrap(), `${this.ad} open`, r.open)) as KeptSession);
      } catch {
        await this.store.del(this.ad);
      }
      return true;
    });
  }

  /**
   * After a start: "open" (the client is unlocked), "passcode" (locked, four digits open it) or "none".
   * With "passcode" the client has its token back, so the master password renews that session too.
   */
  restore(now = Date.now()): Promise<QuickState> {
    return this.run(async () => {
      const r = await this.read();
      this.gen = await this.genNow();
      if (!r) return "none";
      try {
        const wrap = await this.wrap();
        if (r.open) {
          const s = JSON.parse(await unseal(wrap, `${this.ad} open`, r.open)) as KeptSession;
          // #5221: the device's clock set back before the last time this record was used does not count
          const at = QuickLock.at(r, now);
          if (!QuickLock.expired(r, at)) {
            if (!this.client.restoreSession(s, r.proof)) throw new Error("unusable");
            this.tok = s.token;
            if (at !== r.seen) await this.store.set(this.ad, { ...r, seen: at });
            return "open";
          }
          await this.bump();
          if (!(await this.sealLocked(r, s))) return "none";
        } else if (!r.locked || !r.pin) throw new Error("unusable");
        this.client.token = await unseal(wrap, `${this.ad} token`, r.token);
        this.client.sessionKey = r.proof;
        return "passcode";
      } catch {
        await this.store.del(this.ad);
        return "none";
      }
    });
  }

  private async sealLocked(r: QuickRecord, s: KeptSession): Promise<boolean> {
    const key = await this.pinKey(r, s.vk);
    if (!key || !r.pin) {
      await this.store.del(this.ad);
      // #5221: nothing is kept any more, so the session goes back to its usual lifetime (no answer: it ends by itself later)
      if (r.kept && this.client.token) await this.client.request("POST", "/api/session/keep", { keep: false }).catch(() => {});
      return false;
    }
    const inner = JSON.stringify(await seal(key, this.ad, JSON.stringify(s)));
    const wrap = await this.wrap();
    await this.store.set(this.ad, { v: 1, token: await seal(wrap, `${this.ad} token`, s.token), proof: r.proof, until: null, pin: r.pin, locked: await seal(wrap, `${this.ad} locked`, inner), ...(r.seen ? { seen: r.seen } : {}), ...(r.kept ? { kept: r.kept } : {}) } satisfies QuickRecord);
    return true;
  }

  /**
   * Call this just before client.lock(): it takes the session from the client at once and seals it while the
   * caller goes on. True: four digits open the vault again. False: nothing is kept any more.
   */
  lock(): Promise<boolean> {
    const s = this.snapshot();
    return this.run(async () => {
      // #5221: counted first, so a save from another page that is under way finds its session out of date
      await this.bump();
      const r = await this.read();
      if (!r) return false;
      if (r.locked && !r.open) return true;
      if (s) return this.sealLocked(r, s);
      await this.store.del(this.ad);
      return false;
    });
  }

  hasPasscode(): Promise<boolean> {
    return this.run(async () => !!(await this.read())?.pin);
  }

  /** Sets or changes the passcode. The vault is open and save() has run. */
  setPasscode(pin: string): Promise<void> {
    if (!PASSCODE.test(pin)) return Promise.reject(new Error("the passcode is 4 digits"));
    const s = this.snapshot();
    return this.run(async () => {
      const r = await this.read();
      if (!s || !r?.open) throw new Error("this session cannot be kept on this device");
      const salt = random(32);
      const verifier = toB64url(await hkdf(enc.encode(pin), salt, "cap-quick verifier"));
      const { id, secret } = await this.client.request<{ id: string; secret: string }>("POST", "/api/device-pin", { verifier });
      const raw = await this.pinBits(pin, salt, secret);
      const kw = await seal(await aes(await hkdf(fromB64url(s.vk), salt, "cap-quick vault")), this.ad, toB64url(raw));
      raw.fill(0);
      await this.store.set(this.ad, { ...r, pin: { id, salt: toB64url(salt), kw } });
      if (r.pin) await this.dropPin(r.pin.id);
    });
  }

  clearPasscode(): Promise<void> {
    return this.run(async () => {
      const r = await this.read();
      if (!r?.pin) return;
      const { pin, locked, ...rest } = r;
      if (rest.open) await this.store.set(this.ad, rest);
      else await this.store.del(this.ad);
      await this.dropPin(pin.id);
    });
  }

  private async pinBits(pin: string, salt: Uint8Array, secret: string): Promise<Buf> {
    const digits = await hkdf(enc.encode(pin), salt, "cap-quick key");
    const both = new Uint8Array(64);
    both.set(fromB64url(secret), 0);
    both.set(digits, 32);
    const out = await hkdf(both, salt, "cap-quick open");
    both.fill(0);
    return out;
  }

  private async dropPin(id: string) {
    await this.client.request("DELETE", `/api/device-pin/${id}`).catch(() => {});
  }

  /**
   * Opens the locked vault with the four digits. left: 0 means the passcode is gone (too many wrong tries, or the
   * session ended) and the master password is needed. Anything else (no network) throws and changes nothing.
   */
  openWithPasscode(pin: string, until: number | null, now = Date.now()): Promise<PasscodeResult> {
    if (!PASSCODE.test(pin)) return Promise.reject(new Error("the passcode is 4 digits"));
    return this.run(async () => {
      const r = await this.read();
      if (!r?.pin || !r.locked) return { ok: false, left: 0 };
      const wrap = await this.wrap();
      const salt = fromB64url(r.pin.salt);
      let secret: string;
      let next: { id?: unknown; secret?: unknown } | undefined;
      try {
        this.client.token = await unseal(wrap, `${this.ad} token`, r.token);
        this.client.sessionKey = r.proof;
        const verifier = toB64url(await hkdf(enc.encode(pin), salt, "cap-quick verifier"));
        ({ secret, next } = await this.client.request<{ secret: string; next?: { id?: unknown; secret?: unknown } }>("POST", "/api/device-pin/open", { id: r.pin.id, verifier, next: true }));
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
        const left = (e.body as { left?: unknown } | undefined)?.left;
        if (e.status === 403 && typeof left === "number" && left > 0) return { ok: false, left };
        if (e.status !== 401 && e.status !== 410) throw e;
        if (e.status === 401) this.client.token = null;
        await this.store.del(this.ad);
        return { ok: false, left: 0 };
      }
      const raw = await this.pinBits(pin, salt, secret);
      const inner = JSON.parse(await unseal(wrap, `${this.ad} locked`, r.locked)) as Sealed;
      const s = JSON.parse(await unseal(await aes(raw), this.ad, inner)) as KeptSession;
      raw.fill(0);
      if (!this.client.restoreSession(s, r.proof)) throw new Error("the kept session cannot be opened: use the master password");
      // #5221: the server replaced its half and the id with this answer. The passcode's key is made again from the
      // new half, so the next lock seals under it; what a copy of this storage holds is sealed under a half that
      // no longer exists anywhere. (A server from before #5221 sends no `next`: the passcode stays as it is.)
      let pinRec = r.pin;
      if (typeof next?.id === "string" && typeof next.secret === "string") {
        const raw2 = await this.pinBits(pin, salt, next.secret);
        pinRec = { id: next.id, salt: r.pin.salt, kw: await seal(await aes(await hkdf(fromB64url(s.vk), salt, "cap-quick vault")), this.ad, toB64url(raw2)) };
        raw2.fill(0);
      }
      const { locked: _, ...rest } = r;
      await this.store.set(this.ad, { ...rest, pin: pinRec, until, seen: QuickLock.at(r, now), open: await seal(wrap, `${this.ad} open`, JSON.stringify(s)) });
      this.gen = await this.genNow();
      this.tok = s.token;
      return { ok: true };
    });
  }

  /**
   * Signing out (#5221). The copy on this device and the server's half of the passcode go first, while the session
   * still answers; then the session ends. With client.logout() alone the open copy (the vault keys) stayed on the
   * device, and the old digits opened the next session: where a QuickLock exists, sign out through this.
   * The copy is dropped even when the server cannot be reached (logout() then throws, as it always did).
   */
  async signOut(): Promise<void> {
    await this.forget(true).catch(() => {});
    await this.client.logout();
  }

  /** Drops everything kept for this account. With `server`, its half of the passcode too (before signing out). */
  forget(server = false): Promise<void> {
    return this.run(async () => {
      const r = await this.read();
      await this.store.del(this.ad);
      if (server && r?.pin && this.client.token) await this.dropPin(r.pin.id);
    });
  }
}

/** The IndexedDB of the page or the extension. */
export function idbQuickStore(name = "cap-quick"): QuickStore {
  const run = <T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> =>
    new Promise((ok, fail) => {
      const open = indexedDB.open(name, 1);
      open.onupgradeneeded = () => open.result.createObjectStore("kv");
      open.onerror = () => fail(open.error);
      open.onsuccess = () => {
        const db = open.result;
        const tx = db.transaction("kv", mode);
        const r = f(tx.objectStore("kv"));
        tx.oncomplete = () => {
          db.close();
          ok(r.result);
        };
        tx.onerror = tx.onabort = () => {
          db.close();
          fail(tx.error ?? r.error);
        };
      };
    });
  return {
    get: (id) => run<unknown>("readonly", (s) => s.get(id)),
    // the first wrap key wins when two pages make one at the same moment
    set: async (id, v) => {
      if (id === WRAP) await run("readwrite", (s) => s.add(v, id)).catch(() => {});
      else await run("readwrite", (s) => s.put(v, id));
    },
    del: async (id) => void (await run("readwrite", (s) => s.delete(id))),
  };
}
