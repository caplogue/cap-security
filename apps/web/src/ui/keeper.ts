// ---------- #5169: when the vault locks by itself, and what stays on this device ----------
//
// The rules of the open vault, apart from the page (quick.ts gives them the browser's storage and the client;
// test/keeper.test.ts gives them stand-ins):
//   - how long without activity until the vault locks: chosen on this device, "never" unless chosen
//   - the open session is kept by QuickLock (packages/core) so a reload or a restart finds the vault open,
//     and a lock leaves it sealed under the 4-digit passcode when one is set
//   - an account that opens only with a security key keeps nothing: forget(true) each time, and the
//     15 minutes it always had
// Nothing is kept before the account's status was read after this unlock (it says whether it is key-only).

import type { PasscodeResult, QuickState } from "@cap/core";

/** minutes without activity until the vault locks; 0: it does not lock by itself */
export const LOCK_MINUTES = [0, 5, 15, 30, 60, 240] as const;
/** a key-only account locks as it always did */
export const KEY_ONLY_MINUTES = 15;

const K_MINUTES = "cap.autoLock";
/** "1": this device may hold a kept session (read at the start, before any storage is opened) */
const K_MARK = "cap.quick";
/** "1": the hint to set a passcode was shown on this device */
const K_ASKED = "cap.passcodeAsked";

/** The part of QuickLock (packages/core/src/quicklock.ts) used here. */
export interface QuickLike {
  /** false: nothing was written (#5221: the vault was locked from another page since this one opened it); null: this session cannot be kept */
  save(until: number | null): Promise<boolean | null | void>;
  touch(until: number | null): Promise<void>;
  restore(now?: number): Promise<QuickState>;
  lock(): Promise<boolean>;
  hasPasscode(): Promise<boolean>;
  setPasscode(pin: string): Promise<void>;
  clearPasscode(): Promise<void>;
  openWithPasscode(pin: string, until: number | null): Promise<PasscodeResult>;
  forget(server?: boolean): Promise<void>;
}

export interface KeeperDeps {
  /** the kept session of the account on screen; null where nothing can be kept (no IndexedDB, no account yet) */
  quick(): QuickLike | null;
  storage: Pick<Storage, "getItem" | "setItem" | "removeItem"> | null;
  keyOnly(): boolean;
  now(): number;
  /** #5221: this page's open vault is from before a lock made in another page: it locks too */
  lockedElsewhere?(): void;
  /**
   * #5218: whether the vault is kept open on this device, and until when (null: no lock time). The iOS app
   * hands it to its AutoFill extension (quick.ts), which opens without the master password only while true.
   */
  state?(open: boolean, until: number | null): void;
}

export type Keeper = ReturnType<typeof makeKeeper>;

export function makeKeeper(d: KeeperDeps) {
  /** the account's status was read since this unlock */
  let known = false;
  /** when the vault locks by itself (the timer's deadline); null: never */
  let until: number | null = null;
  /** the deadline the kept record holds, as far as this page knows */
  let written: number | null | undefined;
  let pin = false;

  const get = (k: string): string | null => {
    try {
      return d.storage?.getItem(k) ?? null;
    } catch {
      return null;
    }
  };
  const set = (k: string, v: string | null) => {
    try {
      if (v === null) d.storage?.removeItem(k);
      else d.storage?.setItem(k, v);
    } catch {}
  };

  const chosen = (): number => {
    const n = Number(get(K_MINUTES) ?? "0");
    return (LOCK_MINUTES as readonly number[]).includes(n) ? n : 0;
  };
  const minutes = (): number => (d.keyOnly() ? KEY_ONLY_MINUTES : chosen());
  const lockMs = (): number | null => (minutes() === 0 ? null : minutes() * 60_000);
  const deadline = (): number | null => {
    const ms = lockMs();
    return ms === null ? null : d.now() + ms;
  };

  const say = (open: boolean, u: number | null) => {
    try {
      d.state?.(open, u);
    } catch {}
  };

  const keeper = {
    /** what the person chose on this device (a key-only account's 15 minutes are not a choice) */
    chosen,
    minutes,
    lockMs,
    deadline,
    setMinutes(m: number) {
      set(K_MINUTES, (LOCK_MINUTES as readonly number[]).includes(m) && m !== 0 ? String(m) : null);
    },

    /** After each unlock: null until the account's status is read, then whether it is key-only. */
    async account(keyOnly: boolean | null): Promise<void> {
      known = keyOnly !== null;
      if (known) await keeper.keep();
    },

    /** Whether the open vault stays open over a reload, a restart, the screen lock and sleep. */
    keepsOpen: (): boolean => known && !d.keyOnly() && !!d.quick(),

    /** Keeps the open session (after an unlock and after every sync). A key-only account: drops what is kept. */
    async keep(): Promise<void> {
      const q = d.quick();
      if (!q || !known) return;
      if (d.keyOnly()) return keeper.forget(true);
      const u = until;
      const saved = await q.save(u);
      // the offline copy, a session without a device key: nothing to keep, and no reason to lock (#5133)
      if (saved === null) return;
      if (saved === false) {
        // #5221: another page locked the vault and this one did not hear of it: it may not stay open
        known = false;
        written = undefined;
        say(false, null);
        d.lockedElsewhere?.();
        return;
      }
      written = u;
      set(K_MARK, "1");
      say(true, u);
      pin = await q.hasPasscode();
    },

    /** The timer was set anew: the kept session locks at the same time. */
    touch(u: number | null): void {
      until = u;
      const q = d.quick();
      if (!q || !known || d.keyOnly() || written === u) return;
      written = u;
      say(true, u);
      void q.touch(u).catch(() => {});
    },

    /** Read at the start without opening any storage: the first screen waits for restore() only when true. */
    mayHave: (): boolean => get(K_MARK) === "1" && !!d.quick(),

    /**
     * At the start. "open": the client is unlocked. "passcode": locked, four digits open it. `force`: an
     * open session is locked first (an app that had to lock while the page could not: its security key was taken away).
     */
    async restore(force = false): Promise<QuickState> {
      const q = d.quick();
      known = false;
      written = undefined;
      pin = false;
      if (!q) return "none";
      let st: QuickState = "none";
      try {
        if (force) await q.touch(0);
        st = await q.restore(d.now());
        pin = st === "passcode" || (st === "open" && (await q.hasPasscode()));
      } catch {
        st = "none";
      }
      // it was kept, so the account was not key-only then; the status read after this corrects it
      known = st === "open";
      set(K_MARK, st === "none" ? null : "1");
      // open: keep() says so, once the account's status is read
      if (st !== "open") say(false, null);
      return st;
    },

    /**
     * Just before client.lock() (it takes the session from the client at once). True: four digits open the
     * vault again. False: nothing is kept any more.
     */
    lock(): Promise<boolean> {
      const q = d.quick();
      known = false;
      written = undefined;
      say(false, null);
      if (!q) return Promise.resolve(false);
      return q
        .lock()
        .catch(() => false)
        .then((ok) => {
          pin = ok;
          if (!ok) set(K_MARK, null);
          return ok;
        });
    },

    /** Whether this device has a passcode for the account (as last read; no storage is opened). */
    hasPasscode: (): boolean => pin,

    /** Sets or changes the passcode. The vault is open. */
    async setPasscode(code: string): Promise<void> {
      const q = d.quick();
      if (!q || !keeper.keepsOpen()) throw new Error("A passcode cannot be set: this device is not keeping the session.");
      await keeper.keep();
      await q.setPasscode(code);
      pin = true;
      set(K_ASKED, "1");
    },

    async clearPasscode(): Promise<void> {
      await d.quick()?.clearPasscode();
      pin = false;
    },

    /**
     * #5221: right after the master password was changed on this device. The server dropped every device's
     * passcode with the change, so this device's would only fail at the next lock: it is removed here, and the
     * hint to set one is due again.
     */
    async passwordChanged(): Promise<void> {
      if (!pin && !(await d.quick()?.hasPasscode().catch(() => false))) return;
      await keeper.clearPasscode().catch(() => {});
      pin = false;
      set(K_ASKED, null);
    },

    /** left: 0 means the passcode is gone (five wrong tries, or the session ended): the master password is needed. */
    async openWithPasscode(code: string): Promise<PasscodeResult> {
      const q = d.quick();
      if (!q) return { ok: false, left: 0 };
      const u = deadline();
      const r = await q.openWithPasscode(code, u);
      if (r.ok) {
        known = true;
        until = written = u;
        say(true, u);
      } else if (r.left === 0) {
        pin = false;
        set(K_MARK, null);
      }
      return r;
    },

    /** Drops everything kept for the account. With `server`, its half of the passcode too (before signing out). */
    async forget(server = false): Promise<void> {
      set(K_MARK, null);
      pin = false;
      known = false;
      written = undefined;
      say(false, null);
      await d
        .quick()
        ?.forget(server)
        .catch(() => {});
    },

    /** Once per device: after an unlock, say that a passcode can be set. */
    hintDue: (): boolean => keeper.keepsOpen() && !pin && get(K_ASKED) !== "1",
    hintShown: () => set(K_ASKED, "1"),
  };
  return keeper;
}
