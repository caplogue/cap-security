// #5169: the rules of the open vault (src/ui/keeper.ts) against a stand-in for QuickLock that follows
// packages/core/src/quicklock.ts: never locks unless a time is chosen, stays open over a restart, four
// digits after a lock, five wrong tries, and nothing kept for a key-only account.
import { describe, expect, it } from "vitest";
import type { PasscodeResult, QuickState } from "@cap/core";
import { KEY_ONLY_MINUTES, LOCK_MINUTES, makeKeeper, type QuickLike } from "../src/ui/keeper.ts";

const MAX_TRIES = 5;

/** What one device holds for one account (the record in IndexedDB and the server's count of wrong tries). */
class Device {
  open: { until: number | null } | null = null;
  pin: string | null = null;
  tries = 0;
  calls: string[] = [];
}

/** One page's QuickLock over the device. */
function quick(dev: Device, now: () => number): QuickLike {
  return {
    async save(until) {
      dev.calls.push(`save ${until}`);
      dev.open = { until };
    },
    async touch(until) {
      dev.calls.push(`touch ${until}`);
      if (dev.open) dev.open.until = until;
    },
    async restore(at = now()): Promise<QuickState> {
      if (dev.open && (dev.open.until === null || dev.open.until > at)) return "open";
      dev.open = null;
      return dev.pin === null ? "none" : "passcode";
    },
    async lock() {
      dev.calls.push("lock");
      dev.open = null;
      return dev.pin !== null;
    },
    hasPasscode: async () => dev.pin !== null,
    async setPasscode(pin) {
      if (!dev.open) throw new Error("not kept");
      dev.pin = pin;
      dev.tries = 0;
    },
    async clearPasscode() {
      dev.pin = null;
    },
    async openWithPasscode(pin, until): Promise<PasscodeResult> {
      if (dev.pin === null) return { ok: false, left: 0 };
      if (pin !== dev.pin) {
        dev.tries++;
        if (dev.tries >= MAX_TRIES) dev.pin = null;
        return { ok: false, left: Math.max(0, MAX_TRIES - dev.tries) };
      }
      dev.tries = 0;
      dev.open = { until };
      return { ok: true };
    },
    async forget(server) {
      dev.calls.push(`forget ${!!server}`);
      dev.open = null;
      dev.pin = null;
    },
  };
}

function storage() {
  const m = new Map<string, string>();
  return {
    m,
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, v),
    removeItem: (k: string) => void m.delete(k),
  };
}

/** A page: its keeper over the device's storage. A new page() over the same device and store is a reload or a restart. */
function page(dev: Device, store: ReturnType<typeof storage>, opt: { keyOnly?: boolean; at?: { t: number } } = {}) {
  const at = opt.at ?? { t: 1_000_000 };
  const state = { keyOnly: !!opt.keyOnly };
  const keeper = makeKeeper({ quick: () => quick(dev, () => at.t), storage: store, keyOnly: () => state.keyOnly, now: () => at.t });
  return { keeper, at, state };
}

describe("the lock time", () => {
  it("is never unless chosen", () => {
    const { keeper } = page(new Device(), storage());
    expect(keeper.chosen()).toBe(0);
    expect(keeper.lockMs()).toBeNull();
    expect(keeper.deadline()).toBeNull();
  });

  it("offers never, 5, 15, 30, 60 and 240 minutes, kept on the device", () => {
    expect([...LOCK_MINUTES]).toEqual([0, 5, 15, 30, 60, 240]);
    const store = storage();
    const dev = new Device();
    const a = page(dev, store);
    for (const m of [5, 15, 30, 60, 240]) {
      a.keeper.setMinutes(m);
      expect(a.keeper.lockMs()).toBe(m * 60_000);
      expect(a.keeper.deadline()).toBe(a.at.t + m * 60_000);
      // the next page on this device reads the same choice
      expect(page(dev, store).keeper.minutes()).toBe(m);
    }
    a.keeper.setMinutes(0);
    expect(a.keeper.lockMs()).toBeNull();
    expect(store.m.has("cap.autoLock")).toBe(false);
  });

  it("ignores a value that is not offered", () => {
    const store = storage();
    const { keeper } = page(new Device(), store);
    store.m.set("cap.autoLock", "7");
    expect(keeper.chosen()).toBe(0);
    keeper.setMinutes(15);
    keeper.setMinutes(7);
    expect(keeper.chosen()).toBe(0);
  });

  it("is 15 minutes for a key-only account, whatever was chosen", () => {
    const { keeper, state } = page(new Device(), storage(), { keyOnly: true });
    expect(keeper.minutes()).toBe(KEY_ONLY_MINUTES);
    expect(keeper.lockMs()).toBe(15 * 60_000);
    keeper.setMinutes(240);
    expect(keeper.minutes()).toBe(15);
    state.keyOnly = false;
    expect(keeper.minutes()).toBe(240);
  });
});

describe("the open vault stays open", () => {
  it("keeps nothing until the account's status is read", async () => {
    const dev = new Device();
    const { keeper } = page(dev, storage());
    await keeper.keep();
    expect(dev.open).toBeNull();
    expect(keeper.keepsOpen()).toBe(false);
    await keeper.account(false);
    expect(dev.open).toEqual({ until: null });
    expect(keeper.keepsOpen()).toBe(true);
  });

  it("with no lock time: a reload and a restart find it open, however long after", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    await a.keeper.account(false);
    expect(a.keeper.mayHave()).toBe(true);
    const b = page(dev, store, { at: { t: a.at.t + 30 * 24 * 3600_000 } });
    expect(b.keeper.mayHave()).toBe(true);
    expect(await b.keeper.restore()).toBe("open");
    expect(b.keeper.keepsOpen()).toBe(true);
  });

  it("with a lock time: open before it passes, closed after (the master password without a passcode)", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    a.keeper.setMinutes(5);
    a.keeper.touch(a.keeper.deadline());
    await a.keeper.account(false);
    expect(dev.open).toEqual({ until: a.at.t + 300_000 });
    expect(await page(dev, store, { at: { t: a.at.t + 299_000 } }).keeper.restore()).toBe("open");
    const late = page(dev, store, { at: { t: a.at.t + 300_001 } });
    expect(await late.keeper.restore()).toBe("none");
    expect(late.keeper.mayHave()).toBe(false);
    expect(late.keeper.keepsOpen()).toBe(false);
  });

  it("activity moves the kept deadline; the same deadline is not written twice", async () => {
    const dev = new Device();
    const a = page(dev, storage());
    a.keeper.setMinutes(15);
    a.keeper.touch(a.keeper.deadline());
    await a.keeper.account(false);
    a.at.t += 60_000;
    const next = a.keeper.deadline();
    a.keeper.touch(next);
    a.keeper.touch(next);
    await Promise.resolve();
    expect(dev.open).toEqual({ until: next });
    expect(dev.calls.filter((c) => c === `touch ${next}`).length).toBe(1);
  });

  it("a forced start locks what was kept (an app whose page could not lock itself)", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    await a.keeper.account(false);
    await a.keeper.setPasscode("4321");
    expect(await page(dev, store).keeper.restore(true)).toBe("passcode");
    // and without a passcode nothing is left
    const dev2 = new Device();
    const store2 = storage();
    await page(dev2, store2).keeper.account(false);
    expect(await page(dev2, store2).keeper.restore(true)).toBe("none");
    expect(dev2.open).toBeNull();
  });
});

describe("the 4-digit passcode", () => {
  const opened = async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    await a.keeper.account(false);
    return { dev, store, a };
  };

  it("a hint is due once per device, and not once a passcode is set", async () => {
    const { dev, store, a } = await opened();
    expect(a.keeper.hintDue()).toBe(true);
    a.keeper.hintShown();
    expect(a.keeper.hintDue()).toBe(false);
    expect(page(dev, store).keeper.hintDue()).toBe(false);

    const b = await opened();
    await b.a.keeper.setPasscode("1234");
    expect(b.a.keeper.hintDue()).toBe(false);
  });

  it("no hint before the status is read, and none for a key-only account", async () => {
    const dev = new Device();
    const fresh = page(dev, storage());
    expect(fresh.keeper.hintDue()).toBe(false);
    const k = page(new Device(), storage(), { keyOnly: true });
    await k.keeper.account(true);
    expect(k.keeper.hintDue()).toBe(false);
  });

  it("after a lock, four digits open the vault; without a passcode the lock leaves nothing", async () => {
    const { dev, store, a } = await opened();
    expect(await a.keeper.lock()).toBe(false);
    expect(a.keeper.mayHave()).toBe(false);
    expect(await page(dev, store).keeper.restore()).toBe("none");

    const b = await opened();
    await b.a.keeper.setPasscode("2580");
    expect(b.a.keeper.hasPasscode()).toBe(true);
    expect(await b.a.keeper.lock()).toBe(true);
    expect(b.a.keeper.keepsOpen()).toBe(false);
    // the lock holds over a restart
    const c = page(b.dev, b.store);
    expect(c.keeper.mayHave()).toBe(true);
    expect(await c.keeper.restore()).toBe("passcode");
    expect(c.keeper.hasPasscode()).toBe(true);
    expect(await c.keeper.openWithPasscode("2580")).toEqual({ ok: true });
    expect(c.keeper.keepsOpen()).toBe(true);
    expect(await page(b.dev, b.store).keeper.restore()).toBe("open");
  });

  it("opens with the chosen lock time running again", async () => {
    const { dev, a } = await opened();
    a.keeper.setMinutes(30);
    await a.keeper.setPasscode("1111");
    await a.keeper.lock();
    a.at.t += 5_000;
    await a.keeper.openWithPasscode("1111");
    expect(dev.open).toEqual({ until: a.at.t + 30 * 60_000 });
  });

  it("five wrong tries in a row: the passcode is gone and the master password is needed", async () => {
    const { dev, store, a } = await opened();
    await a.keeper.setPasscode("2580");
    await a.keeper.lock();
    for (const left of [4, 3, 2, 1]) expect(await a.keeper.openWithPasscode("0000")).toEqual({ ok: false, left });
    expect(a.keeper.hasPasscode()).toBe(true);
    expect(await a.keeper.openWithPasscode("0000")).toEqual({ ok: false, left: 0 });
    expect(a.keeper.hasPasscode()).toBe(false);
    expect(a.keeper.mayHave()).toBe(false);
    // not even the right one now
    expect(await a.keeper.openWithPasscode("2580")).toEqual({ ok: false, left: 0 });
    expect(await page(dev, store).keeper.restore()).toBe("none");
  });

  it("a right try in between starts the count again", async () => {
    const { a } = await opened();
    await a.keeper.setPasscode("2580");
    await a.keeper.lock();
    for (let i = 0; i < 4; i++) await a.keeper.openWithPasscode("0000");
    expect((await a.keeper.openWithPasscode("2580")).ok).toBe(true);
    await a.keeper.lock();
    expect(await a.keeper.openWithPasscode("0000")).toEqual({ ok: false, left: 4 });
  });

  it("can be changed and removed while the vault is open, and not set while nothing is kept", async () => {
    const { dev, a } = await opened();
    await a.keeper.setPasscode("1234");
    await a.keeper.setPasscode("5678");
    expect(dev.pin).toBe("5678");
    await a.keeper.clearPasscode();
    expect(dev.pin).toBeNull();
    expect(a.keeper.hasPasscode()).toBe(false);
    await a.keeper.lock();
    await expect(a.keeper.setPasscode("1234")).rejects.toThrow(/cannot be set/);
  });
});

describe("an account that opens only with a security key", () => {
  it("keeps nothing: each keep drops what the device and the server hold", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store, { keyOnly: true });
    await a.keeper.account(true);
    expect(dev.open).toBeNull();
    expect(dev.calls).toEqual(["forget true"]);
    expect(a.keeper.keepsOpen()).toBe(false);
    expect(a.keeper.mayHave()).toBe(false);
    expect(await page(dev, store, { keyOnly: true }).keeper.restore()).toBe("none");
    await expect(a.keeper.setPasscode("1234")).rejects.toThrow(/cannot be set/);
    expect(dev.calls.some((c) => c.startsWith("save"))).toBe(false);
  });

  it("turned on while a session and a passcode are kept: both go", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    await a.keeper.account(false);
    await a.keeper.setPasscode("1234");
    a.state.keyOnly = true;
    await a.keeper.account(true);
    expect(dev.open).toBeNull();
    expect(dev.pin).toBeNull();
    expect(a.keeper.hasPasscode()).toBe(false);
    // turned off again: the session is kept from then on
    a.state.keyOnly = false;
    await a.keeper.account(false);
    expect(dev.open).toEqual({ until: null });
  });

  it("signing out forgets the device's and the server's half", async () => {
    const dev = new Device();
    const a = page(dev, storage());
    await a.keeper.account(false);
    await a.keeper.setPasscode("1234");
    await a.keeper.forget(true);
    expect(dev.calls.at(-1)).toBe("forget true");
    expect(dev.open).toBeNull();
    expect(a.keeper.keepsOpen()).toBe(false);
    expect(a.keeper.mayHave()).toBe(false);
  });
});

// ---------- #5221 ----------
describe("#5221 the master password was changed, and a lock made in another page", () => {
  it("4: right after the change the passcode is removed on this device and the hint is due again", async () => {
    const dev = new Device();
    const store = storage();
    const a = page(dev, store);
    await a.keeper.account(false);
    await a.keeper.setPasscode("1234");
    expect(a.keeper.hasPasscode()).toBe(true);
    expect(a.keeper.hintDue()).toBe(false);
    await a.keeper.passwordChanged();
    expect(a.keeper.hasPasscode()).toBe(false);
    expect(dev.pin).toBeNull();
    // the vault itself stays open, and a lock now leaves nothing that four digits could open
    expect(dev.open).toEqual({ until: null });
    expect(a.keeper.hintDue()).toBe(true);
    expect(await a.keeper.lock()).toBe(false);
    // without a passcode nothing changes
    const dev2 = new Device();
    const b = page(dev2, storage());
    await b.keeper.account(false);
    b.keeper.hintShown();
    await b.keeper.passwordChanged();
    expect(b.keeper.hintDue()).toBe(false);
  });

  it("8: a save the storage refuses (locked from another page) locks this page too and keeps nothing", async () => {
    const dev = new Device();
    const store = storage();
    let refused = false;
    let locked = 0;
    const q = quick(dev, () => 1_000_000);
    const keeper = makeKeeper({
      quick: () => ({ ...q, save: async (u) => (refused ? false : q.save(u)) }),
      storage: store,
      keyOnly: () => false,
      now: () => 1_000_000,
      lockedElsewhere: () => void locked++,
    });
    await keeper.account(false);
    expect(keeper.keepsOpen()).toBe(true);
    expect(locked).toBe(0);
    refused = true;
    dev.open = null;
    await keeper.keep();
    expect(locked).toBe(1);
    expect(keeper.keepsOpen()).toBe(false);
    expect(dev.open).toBeNull();
  });

  it("9: a session that cannot be kept (the offline copy: save answers null) does not lock the page (#5133)", async () => {
    const dev = new Device();
    const store = storage();
    let locked = 0;
    const q = quick(dev, () => 1_000_000);
    const keeper = makeKeeper({
      quick: () => ({ ...q, save: async () => null }),
      storage: store,
      keyOnly: () => false,
      now: () => 1_000_000,
      lockedElsewhere: () => void locked++,
    });
    await keeper.account(false);
    await keeper.keep();
    expect(locked).toBe(0);
    expect(dev.open).toBeNull();
    expect(store.m.has("cap.quick")).toBe(false);
  });
});

// #5218: the iOS app hands this to its AutoFill extension (quick.ts tellApp -> capVaultState)
describe("what the app hears about the open vault (#5218)", () => {
  function heard(dev: Device, store: ReturnType<typeof storage>, at = { t: 1_000_000 }, keyOnly = false) {
    const said: { open: boolean; until: number | null }[] = [];
    const keeper = makeKeeper({ quick: () => quick(dev, () => at.t), storage: store, keyOnly: () => keyOnly, now: () => at.t, state: (open, until) => void said.push({ open, until }) });
    return { keeper, said, at };
  }

  it("says open once the session is kept, with the lock time, and closed at a lock", async () => {
    const { keeper, said } = heard(new Device(), storage());
    await keeper.keep();
    expect(said).toEqual([]);
    await keeper.account(false);
    expect(said.at(-1)).toEqual({ open: true, until: null });
    keeper.setMinutes(15);
    keeper.touch(keeper.deadline());
    expect(said.at(-1)).toEqual({ open: true, until: 1_000_000 + 15 * 60_000 });
    await keeper.lock();
    expect(said.at(-1)).toEqual({ open: false, until: null });
  });

  it("says closed at a sign-out, and at a start that finds nothing open", async () => {
    const dev = new Device();
    const store = storage();
    const a = heard(dev, store);
    await a.keeper.account(false);
    await a.keeper.forget(true);
    expect(a.said.at(-1)).toEqual({ open: false, until: null });
    const b = heard(dev, store);
    expect(await b.keeper.restore()).toBe("none");
    expect(b.said).toEqual([{ open: false, until: null }]);
  });

  it("a start that finds the vault open says so when the status is read; a forced start says closed", async () => {
    const dev = new Device();
    const store = storage();
    await heard(dev, store).keeper.account(false);
    const b = heard(dev, store);
    expect(await b.keeper.restore()).toBe("open");
    expect(b.said).toEqual([]);
    await b.keeper.account(false);
    expect(b.said.at(-1)).toEqual({ open: true, until: null });
    const c = heard(dev, store);
    expect(await c.keeper.restore(true)).not.toBe("open");
    expect(c.said.at(-1)).toEqual({ open: false, until: null });
  });

  it("a key-only account never says open", async () => {
    const { keeper, said } = heard(new Device(), storage(), { t: 1_000_000 }, true);
    await keeper.account(true);
    keeper.touch(keeper.deadline());
    expect(said.some((s) => s.open)).toBe(false);
  });
});
