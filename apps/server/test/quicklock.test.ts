// #5169: QuickLock (@cap/core quicklock.ts) against the server: the session a device keeps and its 4-digit
// passcode, through the real CapClient (bound sessions, 監査 T-59) and src/routes/devicepin.ts.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiError, CapClient, newId, QuickLock, quickSlot, type QuickStore } from "@cap/core";
import { SoftKey } from "./softkey.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const pw = "quick lock test master password, long enough";
const w = inProcess();
beforeAll(() => w.install());
afterAll(() => w.restore());

/** IndexedDB in memory: plain data is copied, a CryptoKey stays the same key. */
function clone<T>(v: T): T {
  if (v instanceof CryptoKey || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(clone) as T;
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clone(x)])) as T;
}
function memStore() {
  const m = new Map<string, unknown>();
  return { m, get: async (id: string) => clone(m.get(id)), set: async (id: string, v: unknown) => void m.set(id, clone(v)), del: async (id: string) => void m.delete(id) } satisfies QuickStore & { m: Map<string, unknown> };
}
type Store = ReturnType<typeof memStore>;

let n = 0;
const newEmail = (tag: string) => `quick-${tag}-${Date.now()}-${n++}@example.test`;
const ad = (email: string) => `cap-quick ${quickSlot(ORIGIN, email)}`;
const rec = (st: Store, email: string) => st.m.get(ad(email)) as Json | undefined;

/** The app on one device: its storage, and a client and QuickLock as after a start. */
function start(st: Store, email: string) {
  const c = new CapClient(ORIGIN);
  c.bindSessions = true;
  return { c, q: new QuickLock(st, c, quickSlot(ORIGIN, email)) };
}

/** Registered, signed in on a device, one item in the vault, the session kept. */
async function account(tag: string) {
  const email = newEmail(tag);
  const st = memStore();
  const { c, q } = start(st, email);
  // sign-ups are limited per address: each account signs up from its own
  const home = w.device.ip;
  w.device.ip = `10.91.0.${n}`;
  await c.register(email, pw).finally(() => (w.device.ip = home));
  await c.login(email, pw);
  const item = newId();
  await c.putItem(item, 0, { title: "kept", password: "s3cret" });
  await q.save(null);
  return { email, st, c, q, item };
}

/** What the app does when the vault locks. */
async function lock(q: QuickLock, c: CapClient): Promise<boolean> {
  const sealed = q.lock();
  c.lock();
  return sealed;
}
const readItem = async (c: CapClient, id: string) => (await c.sync()).items.find((x) => x.id === id)?.body as Json | undefined;
async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}
const sessions = (email: string) =>
  w.store.D1.prepare("SELECT keep, bound FROM session WHERE account_id = (SELECT id FROM account WHERE email = ?)").bind(email).all<{ keep: number; bound: number }>();
const pins = async (email: string) =>
  (await w.store.D1.prepare("SELECT id, tries FROM device_pin WHERE account_id = (SELECT id FROM account WHERE email = ?)").bind(email).all<{ id: string; tries: number }>()).results;

/** A soft security key with a PRF output (test/keypin.test.ts). */
function key() {
  const soft = new SoftKey(true);
  return { soft, prf: crypto.getRandomValues(new Uint8Array(32)) };
}

describe("a device keeps its session and opens with four digits", () => {
  it("sign in, keep, set a passcode, lock; after a restart the digits open the vault and it syncs", async () => {
    const { email, st, c, q, item } = await account("flow");
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
    await q.setPasscode("4821");
    expect(await pins(email)).toHaveLength(1);
    expect(await lock(q, c)).toBe(true);
    expect(c.exportSession()).toBeNull();

    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    await expect(b.c.sync()).rejects.toThrow("locked");
    expect(await b.q.openWithPasscode("0000", null)).toEqual({ ok: false, left: 4 });
    expect(await b.q.openWithPasscode("4821", null)).toEqual({ ok: true });
    expect(await readItem(b.c, item)).toMatchObject({ title: "kept", password: "s3cret" });
    // writing works too, and the vault that stays open comes back open
    const more = newId();
    await b.c.putItem(more, 0, { title: "after the passcode" });
    await b.q.save(null);
    const d = start(st, email);
    expect(await d.q.restore()).toBe("open");
    expect(await readItem(d.c, more)).toMatchObject({ title: "after the passcode" });
    // opened without the master password: its key is not there, changing the password asks for it
    expect(d.c.unlockedByPassword).toBe(false);
    await expect(d.c.changePassword(`${pw} 2`)).rejects.toThrow("master password");
    expect((await pins(email))[0]!.tries).toBe(0);
  });

  it("#5431 the master password typed again gives the kept vault its key back: the password changes without a lock", async () => {
    const { email, st, c, q, item } = await account("again");
    void c;
    void q;
    const d = start(st, email);
    expect(await d.q.restore()).toBe("open");
    expect(d.c.unlockedByPassword).toBe(false);
    // a wrong password changes nothing
    expect(await d.c.passwordAgain(email, `${pw} wrong`)).toBe(false);
    expect(d.c.unlockedByPassword).toBe(false);
    await expect(d.c.changePassword(`${pw} 2`)).rejects.toThrow("master password");
    // the right one: same vault, still open, and the change goes through
    expect(await d.c.passwordAgain(email, pw)).toBe(true);
    expect(d.c.unlockedByPassword).toBe(true);
    expect(await readItem(d.c, item)).toMatchObject({ title: "kept", password: "s3cret" });
    await d.c.changePassword(`${pw} 2`);
    expect(await d.c.verifyMasterPassword(email, `${pw} 2`)).toBe(true);
    // what the device keeps still has no key made from the password
    await d.q.save(null);
    const e = start(st, email);
    expect(await e.q.restore()).toBe("open");
    expect(e.c.unlockedByPassword).toBe(false);
    // a fresh sign-in with the new password opens the same item
    const f = new CapClient(ORIGIN);
    f.bindSessions = true;
    await f.login(email, `${pw} 2`);
    expect(await readItem(f, item)).toMatchObject({ title: "kept", password: "s3cret" });
    await expect(new CapClient(ORIGIN).login(email, pw)).rejects.toThrow();
  });

  it("five wrong passcodes: the digits open nothing any more, the master password does", async () => {
    const { email, st, c, q, item } = await account("five");
    await q.setPasscode("1111");
    await lock(q, c);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    for (const left of [4, 3, 2, 1, 0]) expect(await b.q.openWithPasscode("2222", null)).toEqual({ ok: false, left });
    expect(rec(st, email)).toBeUndefined();
    expect(await pins(email)).toEqual([]);
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: false, left: 0 });
    expect(b.c.exportSession()).toBeNull();
    expect(await start(st, email).q.restore()).toBe("none");

    // the session is still there: the master password opens it (and renews its token)
    const old = b.c.token;
    await b.c.unlock(email, pw);
    expect(b.c.token).not.toBe(old);
    expect(await readItem(b.c, item)).toMatchObject({ title: "kept" });
    await b.q.save(null);
    expect(await b.q.hasPasscode()).toBe(false);
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
    await b.q.setPasscode("3333");
    await lock(b.q, b.c);
    expect(await start(st, email).q.openWithPasscode("3333", null)).toEqual({ ok: true });
  });

  it("the master password instead of the digits: the renewed session is kept and the passcode goes on", async () => {
    const { email, st, c, q, item } = await account("master");
    await q.setPasscode("5150");
    await lock(q, c);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    await b.c.unlock(email, pw);
    await b.q.save(null);
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
    await lock(b.q, b.c);
    const d = start(st, email);
    expect(await d.q.restore()).toBe("passcode");
    expect(await d.q.openWithPasscode("5150", null)).toEqual({ ok: true });
    expect(await readItem(d.c, item)).toMatchObject({ title: "kept" });
  });

  it("another device's session does not open this device's copy, and cannot use up its tries", async () => {
    const { email, st, c, q, item } = await account("other");
    await q.setPasscode("7777");
    await lock(q, c);

    // a second device of the same account, signed in with the master password
    const st2 = memStore();
    const two = start(st2, email);
    await two.c.login(email, pw);
    await two.q.save(null);

    // 1. this device's record without its wrap key (the file was copied, the key store was not)
    const copy = memStore();
    copy.m.set(ad(email), st.m.get(ad(email)));
    const x = start(copy, email);
    expect(await x.q.restore()).toBe("none");
    expect(await x.q.openWithPasscode("7777", null)).toEqual({ ok: false, left: 0 });

    // 2. this device's record and wrap key, but the other device's session key: the server refuses the request
    //    (a bound session), nothing is counted against the passcode
    const mixed = memStore();
    for (const [k, v] of st.m) mixed.m.set(k, clone(v));
    (mixed.m.get(ad(email)) as Json).proof = two.c.sessionKey;
    const y = start(mixed, email);
    expect(await y.q.openWithPasscode("7777", null)).toEqual({ ok: false, left: 0 });
    expect(y.c.exportSession()).toBeNull();
    expect(await pins(email)).toMatchObject([{ tries: 0 }]);

    // 3. the other device's own session with this device's passcode id and wrong digits: these do count (same
    //    account), but the id is known only to this device's storage
    const id = (rec(st, email)!.pin as { id: string }).id;
    const guess = btoa(String.fromCharCode(...new Uint8Array(32).fill(9))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    expect(await status(two.c.request("POST", "/api/device-pin/open", { id, verifier: guess }))).toBe(403);

    // 4. another account's session: no such passcode
    const stranger = await account("stranger");
    expect(await status(stranger.c.request("POST", "/api/device-pin/open", { id, verifier: guess }))).toBe(410);
    expect(await pins(email)).toMatchObject([{ tries: 1 }]);

    // this device still opens with its digits
    const b = start(st, email);
    expect(await b.q.openWithPasscode("7777", null)).toEqual({ ok: true });
    expect(await readItem(b.c, item)).toMatchObject({ title: "kept" });
  });

  it("signed out from another device: the digits open nothing and the copy is dropped", async () => {
    const { email, st, c, q } = await account("ended");
    await q.setPasscode("2468");
    await lock(q, c);
    await w.store.D1.prepare("DELETE FROM session WHERE account_id = (SELECT id FROM account WHERE email = ?)").bind(email).run();
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    expect(await b.q.openWithPasscode("2468", null)).toEqual({ ok: false, left: 0 });
    expect(rec(st, email)).toBeUndefined();
    expect(b.c.token).toBeNull();
    // the right digits were not checked: the passcode row is untouched (it goes with the account's next password change)
    expect(await pins(email)).toMatchObject([{ tries: 0 }]);
  });
});

describe("after the master password changes", () => {
  it("changed on this device: the server drops every passcode; the device still says it has one until it is used", async () => {
    const { email, st, c, q, item } = await account("chpw");
    await q.setPasscode("1234");
    const pw2 = `${pw} changed`;
    await c.changePassword(pw2);
    await q.save(null);
    expect(await pins(email)).toEqual([]);
    // an app that does nothing after the change (#5221: the web vault calls keeper.passwordChanged, see the test below):
    // the device cannot know, hasPasscode() and lock() still answer true
    expect(await q.hasPasscode()).toBe(true);
    expect(await lock(q, c)).toBe(true);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    expect(await b.q.openWithPasscode("1234", null)).toEqual({ ok: false, left: 0 });
    expect(rec(st, email)).toBeUndefined();
    // the new master password opens the same session; the old one does not
    await expect(b.c.unlock(email, pw)).rejects.toThrow();
    await b.c.unlock(email, pw2);
    expect(await readItem(b.c, item)).toMatchObject({ title: "kept" });
    // setting the passcode again after the change makes it work
    await b.q.save(null);
    await b.q.setPasscode("1234");
    await lock(b.q, b.c);
    expect(await start(st, email).q.openWithPasscode("1234", null)).toEqual({ ok: true });
  });

  it("an app that sets the passcode again right after the change keeps it working", async () => {
    const { email, st, c, q } = await account("chpw2");
    await q.setPasscode("1234");
    await c.changePassword(`${pw} changed`);
    await q.save(null);
    await q.setPasscode("1234");
    expect(await pins(email)).toHaveLength(1);
    await lock(q, c);
    expect(await start(st, email).q.openWithPasscode("1234", null)).toEqual({ ok: true });
  });

  it("changed on another device: this device's session is over, its digits open nothing", async () => {
    const { email, st, c, q } = await account("chpw3");
    await q.setPasscode("1234");
    await lock(q, c);
    const two = start(memStore(), email);
    await two.c.login(email, pw);
    await two.c.changePassword(`${pw} changed`);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    expect(await b.q.openWithPasscode("1234", null)).toEqual({ ok: false, left: 0 });
    expect(b.c.token).toBeNull();
    expect(rec(st, email)).toBeUndefined();

    // the same, while the copy was open rather than locked: it comes back "open" but the server refuses it
    const three = await account("chpw4");
    const other = start(memStore(), three.email);
    await other.c.login(three.email, pw);
    await other.c.changePassword(`${pw} changed`);
    const d = start(three.st, three.email);
    expect(await d.q.restore()).toBe("open");
    expect(await status(d.c.sync())).toBe(401);
  });
});

describe("opened again with a passkey", () => {
  async function withKey(tag: string) {
    const a = await account(tag);
    const k = key();
    const ch = await a.c.passkeyRegistrationOptions(a.email, pw, "security_key");
    await a.c.addPasskey(ch.challenge_id, k.soft.create(ch.options as Json), k.prf);
    const signIn = async (c: CapClient) => {
      const o = await c.passkeyLoginOptions(a.email);
      expect(await c.loginWithPasskey(o.challenge_id, k.soft.get(o.options as Json), k.prf)).toBe(true);
    };
    return { ...a, signIn };
  }

  it("signed out without forget(), then a new session with the passkey: the old digits open the new session", async () => {
    const { email, st, c, q, item, signIn } = await withKey("pk");
    await q.setPasscode("8642");
    await c.logout(); // the app did not call forget(true): the copy and the server's half stay

    // the stale copy by itself: the session is gone
    const stale = start(st, email);
    expect(await stale.q.restore()).toBe("open");
    expect(await status(stale.c.sync())).toBe(401);

    const b = start(st, email);
    await signIn(b.c);
    expect(b.c.exportSession()).toMatchObject({ ak: null, bound: true });
    await b.q.save(null);
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
    expect(await b.q.hasPasscode()).toBe(true);
    expect(await lock(b.q, b.c)).toBe(true);
    const d = start(st, email);
    expect(await d.q.restore()).toBe("passcode");
    expect(await d.q.openWithPasscode("8642", null)).toEqual({ ok: true });
    expect(d.c.token).toBe(b.c.token);
    expect(await readItem(d.c, item)).toMatchObject({ title: "kept" });
  });

  it("signed out with forget(true): the old digits are gone, here and on the server", async () => {
    const { email, st, c, q, signIn } = await withKey("pk2");
    await q.setPasscode("8642");
    await q.forget(true);
    await c.logout();
    expect(await pins(email)).toEqual([]);
    expect(rec(st, email)).toBeUndefined();

    const b = start(st, email);
    expect(await b.q.restore()).toBe("none");
    await signIn(b.c);
    await b.q.save(null);
    expect(await b.q.hasPasscode()).toBe(false);
    expect(await lock(b.q, b.c)).toBe(false);
    expect(await start(st, email).q.openWithPasscode("8642", null)).toEqual({ ok: false, left: 0 });
  });

  it("locked with a passcode, then the session ends and the passkey makes a new one: the next save replaces the locked copy", async () => {
    const { email, st, c, q, item, signIn } = await withKey("pk3");
    await q.setPasscode("8642");
    await lock(q, c);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    await signIn(b.c); // a new session and a new device key; the old session stays on the server
    await b.q.save(null);
    expect(rec(st, email)!.locked).toBeUndefined();
    expect(await lock(b.q, b.c)).toBe(true);
    const d = start(st, email);
    expect(await d.q.openWithPasscode("8642", null)).toEqual({ ok: true });
    expect(await readItem(d.c, item)).toMatchObject({ title: "kept" });
    // #5221: the session the locked copy held is ended by the save that replaces it (before: it lived on, kept, for 90 days)
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
  });
});

// ---------- #5221: the weak spots of the first version (docs/QUICK_LOCK_HANDOFF.md 1, 2, 4, 5, 7, 8) ----------
const copyOf = (st: Store) => {
  const c = memStore();
  for (const [k, v] of st.m) c.m.set(k, clone(v));
  return c;
};
const pinId = (st: Store, email: string) => (rec(st, email)!.pin as { id: string }).id;
const keptTokens = async (email: string) =>
  (await w.store.D1.prepare("SELECT token_hash FROM session WHERE keep = 1 AND account_id = (SELECT id FROM account WHERE email = ?)").bind(email).all<{ token_hash: string }>()).results.length;

describe("#5221 a copy of the device's storage", () => {
  it("1: the right passcode replaces the server's half and the id; the copy opens nothing and counts against nobody", async () => {
    const { email, st, c, q, item } = await account("rot");
    await q.setPasscode("4821");
    await lock(q, c);
    const stolen = copyOf(st);
    const before = (await w.store.D1.prepare("SELECT id, secret FROM device_pin WHERE id = ?").bind(pinId(st, email)).first<{ id: string; secret: string }>())!;

    const owner = start(st, email);
    expect(await owner.q.openWithPasscode("4821", null)).toEqual({ ok: true });
    const after = (await w.store.D1.prepare("SELECT id, secret, tries FROM device_pin WHERE account_id = (SELECT id FROM account WHERE email = ?)").bind(email).all<{ id: string; secret: string; tries: number }>()).results;
    expect(after).toHaveLength(1);
    expect(after[0]!.id).not.toBe(before.id);
    expect(after[0]!.secret).not.toBe(before.secret);
    expect(pinId(st, email)).toBe(after[0]!.id);

    // the copy, with the device's own session key (the whole browser profile was copied): wrong digits, then the right ones
    const thief = start(stolen, email);
    expect(await thief.q.openWithPasscode("0000", null)).toEqual({ ok: false, left: 0 });
    expect(await start(copyOf(stolen), email).q.openWithPasscode("4821", null)).toEqual({ ok: false, left: 0 });
    expect(await pins(email)).toMatchObject([{ id: after[0]!.id, tries: 0 }]);

    // the owner goes on: lock, open, lock, open; every time another half
    const seen = new Set([before.secret, after[0]!.secret]);
    for (let i = 0; i < 3; i++) {
      expect(await lock(owner.q, owner.c)).toBe(true);
      expect(await owner.q.openWithPasscode("4821", null)).toEqual({ ok: true });
      const row = (await w.store.D1.prepare("SELECT id, secret FROM device_pin WHERE id = ?").bind(pinId(st, email)).first<{ id: string; secret: string }>())!;
      expect(seen.has(row.secret)).toBe(false);
      seen.add(row.secret);
    }
    expect(await pins(email)).toHaveLength(1);
    expect(await readItem(owner.c, item)).toMatchObject({ title: "kept" });
  });

  it("1: the answer names the new half only once; the same request again is a wrong id", async () => {
    const { email, st, c, q } = await account("rot2");
    await q.setPasscode("1357");
    await lock(q, c);
    const id = pinId(st, email);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    // what the device sends, taken from a first try that fails on purpose
    let sent: { id: string; verifier: string } | null = null;
    const real = b.c.request.bind(b.c);
    Object.assign(b.c, {
      request: async (m: string, p: string, body?: unknown) => {
        if (p === "/api/device-pin/open") sent = body as { id: string; verifier: string };
        return real(m, p, body);
      },
    });
    expect(await b.q.openWithPasscode("1357", null)).toEqual({ ok: true });
    expect(sent!.id).toBe(id);
    // replayed by whoever saw the request: the id is gone
    expect(await status(real("POST", "/api/device-pin/open", sent))).toBe(410);
    expect(await pins(email)).toMatchObject([{ tries: 0 }]);
  });

  it("1: an app from before #5221 (it does not ask for `next`) keeps its row and goes on opening", async () => {
    const { email, st, c, q } = await account("rot3");
    await q.setPasscode("1357");
    await lock(q, c);
    const id = pinId(st, email);
    const b = start(st, email);
    expect(await b.q.restore()).toBe("passcode");
    const real = b.c.request.bind(b.c);
    Object.assign(b.c, {
      request: async (m: string, p: string, body?: Record<string, unknown>) => {
        if (p === "/api/device-pin/open") delete body!.next;
        return real(m, p, body);
      },
    });
    for (let i = 0; i < 2; i++) {
      expect(await b.q.openWithPasscode("1357", null)).toEqual({ ok: true });
      expect(await pins(email)).toMatchObject([{ id, tries: 0 }]);
      expect(await lock(b.q, b.c)).toBe(true);
    }
  });
});

describe("#5221 sessions kept for a device", () => {
  it("7: signing in again on the device ends the session it kept before; another device's kept session stays", async () => {
    const { email, st, c } = await account("old");
    // a second device with its own kept session
    const st2 = memStore();
    const two = start(st2, email);
    await two.c.login(email, pw);
    await two.q.save(null);
    expect(await keptTokens(email)).toBe(2);

    // the first device signs in again without signing out (the app was closed, the password typed anew)
    const oldToken = c.token!;
    const b = start(st, email);
    await b.c.login(email, pw);
    expect(await b.q.save(null)).toBe(true);
    expect(await keptTokens(email)).toBe(2);
    expect(await status(c.sync())).toBe(401);
    expect(await status(two.c.sync())).toBe(0);
    expect(await status(b.c.sync())).toBe(0);
    expect(b.c.token).not.toBe(oldToken);
  });

  it("7: `old` ends only a kept session of the same account, never the asking one or a stranger's", async () => {
    const mine = await account("old2");
    const stranger = await account("old3");
    // somebody else's token, and the asking session's own
    expect(await status(mine.c.request("POST", "/api/session/keep", { keep: true, old: stranger.c.token }))).toBe(0);
    expect(await status(stranger.c.sync())).toBe(0);
    expect(await status(mine.c.request("POST", "/api/session/keep", { keep: true, old: mine.c.token }))).toBe(0);
    expect(await status(mine.c.sync())).toBe(0);
    expect(await status(mine.c.request("POST", "/api/session/keep", { keep: true, old: 7 }))).toBe(400);
    // a session of the same account that is not kept (signed in on a device that keeps nothing) is not ended by it
    const plain = start(memStore(), mine.email);
    await plain.c.login(mine.email, pw);
    expect(await status(mine.c.request("POST", "/api/session/keep", { keep: true, old: plain.c.token }))).toBe(0);
    expect(await status(plain.c.sync())).toBe(0);
  });

  it("7: a lock without a passcode keeps nothing, and the session has its usual lifetime again", async () => {
    const { email, c, q } = await account("unkeep");
    expect((await sessions(email)).results).toEqual([{ keep: 1, bound: 1 }]);
    expect(await lock(q, c)).toBe(false);
    expect((await sessions(email)).results).toEqual([{ keep: 0, bound: 1 }]);
  });
});

describe("#5221 after the master password changes, and signing out", () => {
  it("4: the passcode is removed right after the change: the device no longer says it has one, a lock keeps nothing", async () => {
    const { email, st, c, q } = await account("chpw3");
    await q.setPasscode("1234");
    await c.changePassword(`${pw} changed`);
    await q.save(null);
    // what the app does now (apps/web keeper.passwordChanged)
    await q.clearPasscode();
    expect(await q.hasPasscode()).toBe(false);
    expect(await pins(email)).toEqual([]);
    expect(rec(st, email)?.open).toBeTruthy();
    expect(await lock(q, c)).toBe(false);
    expect(rec(st, email)).toBeUndefined();
    expect(await start(st, email).q.restore()).toBe("none");
  });

  it("5: signOut leaves nothing on the device or the server, and the old digits open no later session", async () => {
    const { email, st, c, q } = await account("out");
    await q.setPasscode("8642");
    await q.signOut();
    expect(rec(st, email)).toBeUndefined();
    expect(await pins(email)).toEqual([]);
    expect((await sessions(email)).results).toEqual([]);
    expect(c.token).toBeNull();
    // signed in again: nothing of the old passcode is there
    const b = start(st, email);
    expect(await b.q.restore()).toBe("none");
    await b.c.login(email, pw);
    await b.q.save(null);
    expect(await b.q.hasPasscode()).toBe(false);
    expect(await lock(b.q, b.c)).toBe(false);
    expect(await start(st, email).q.openWithPasscode("8642", null)).toEqual({ ok: false, left: 0 });
  });
});

describe("#5221 the device's clock, and two pages", () => {
  it("2: past its time the copy is sealed while the app runs; a clock set back opens nothing without the digits", async () => {
    const { email, st, c, q, item } = await account("clock");
    const t0 = Date.now();
    await q.save(t0 + 60_000);
    await q.setPasscode("2468");
    expect(await q.expire(t0 + 30_000)).toBe(false);
    expect(await q.expire(t0 + 60_000)).toBe(true);
    c.lock();
    expect(rec(st, email)?.open).toBeUndefined();
    const back = start(st, email);
    expect(await back.q.restore(t0 - 3_600_000)).toBe("passcode");
    await expect(back.c.sync()).rejects.toThrow("locked");
    expect(await back.q.openWithPasscode("2468", null)).toEqual({ ok: true });
    expect(await readItem(back.c, item)).toMatchObject({ title: "kept" });

    // without a passcode: last used after the deadline, then the clock is set back before it
    const two = await account("clock2");
    const t1 = Date.now();
    await two.q.save(t1 + 60_000, t1 + 120_000);
    const late = start(two.st, two.email);
    expect(await late.q.restore(t1)).toBe("none");
    expect(rec(two.st, two.email)).toBeUndefined();
  });

  it("8: a second page cannot write the open copy back after the first page locked", async () => {
    const { email, st, c, q } = await account("pages");
    await q.setPasscode("1357");
    const b = start(st, email);
    expect(await b.q.restore()).toBe("open");
    expect(await lock(q, c)).toBe(true);
    expect(await b.q.save(null)).toBe(false);
    expect(rec(st, email)?.open).toBeUndefined();
    expect(rec(st, email)?.locked).toBeTruthy();
    // the digits still open it, from either page
    expect(await lock(b.q, b.c)).toBe(true);
    expect(await b.q.openWithPasscode("1357", null)).toEqual({ ok: true });
    expect(await b.q.save(null)).toBe(true);
  });
});

