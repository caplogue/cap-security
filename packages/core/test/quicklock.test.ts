// #5169: the vault that stays open on its device and opens with four digits (src/quicklock.ts).
// A store in memory, a real CapClient opened from made-up keys, and a stand-in for the server's
// /api/session/keep and /api/device-pin (same answers as apps/server/src/routes/devicepin.ts).
import { describe, expect, it } from "vitest";
import { ApiError, CapClient, type KeptSession } from "../src/client.ts";
import { fromB64url, toB64url } from "../src/encoding.ts";
import { newSessionKey } from "../src/proof.ts";
import { QuickLock, quickSlot, type QuickStore } from "../src/quicklock.ts";

const ORIGIN = "https://vault.example.test";
const EMAIL = "quick@example.test";
const SLOT = quickSlot(ORIGIN, EMAIL);
const AD = `cap-quick ${SLOT}`;
const rnd = (n: number) => toB64url(crypto.getRandomValues(new Uint8Array(n)));
const HOUR = 3_600_000;

type Rec = Record<string, unknown> & { pin?: { id: string; salt: string; kw: unknown }; open?: unknown; locked?: unknown; until: number | null; kept?: boolean };

/** Structured clone as IndexedDB does it: plain data is copied, a CryptoKey stays the same key. */
function clone<T>(v: T): T {
  if (v instanceof CryptoKey || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(clone) as T;
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, clone(x)])) as T;
}

function memStore() {
  const m = new Map<string, unknown>();
  const st = {
    m,
    sets: 0,
    /** a set waits for this (a slow disk) */
    gate: null as Promise<void> | null,
    rec: () => m.get(AD) as Rec | undefined,
    get: async (id: string) => clone(m.get(id)),
    set: async (id: string, v: unknown) => {
      if (st.gate) await st.gate;
      st.sets++;
      m.set(id, clone(v));
    },
    del: async (id: string) => void m.delete(id),
  };
  return st satisfies QuickStore & Record<string, unknown>;
}
type Store = ReturnType<typeof memStore>;

/** What the server does for a device's passcode. */
function fakeServer() {
  const sv = {
    pins: new Map<string, { verifier: string; secret: string; tries: number }>(),
    calls: [] as string[],
    keeps: 0,
    /** #5221: keep:false requests, and the tokens of the sessions a new sign-in told the server to end */
    unkeeps: 0,
    ended: [] as string[],
    /** false: a server from before #5221 (a right passcode changes nothing on it) */
    rotate: true,
    /** "down": no connection; a number: every request gets that status */
    fail: null as "down" | number | null,
    failKeep: null as "down" | number | null,
    handle: async (method: string, path: string, body?: unknown): Promise<unknown> => {
      sv.calls.push(`${method} ${path}`);
      const b = (body ?? {}) as { verifier?: string; id?: string; keep?: boolean; old?: string; next?: boolean };
      const f = path === "/api/session/keep" ? (sv.failKeep ?? sv.fail) : sv.fail;
      if (f === "down") throw new TypeError("fetch failed");
      if (f) throw new ApiError(f, "refused");
      if (path === "/api/session/keep") {
        if (b.keep === false) sv.unkeeps++;
        else sv.keeps++;
        if (typeof b.old === "string") sv.ended.push(b.old);
        return { keep: b.keep !== false };
      }
      if (method === "POST" && path === "/api/device-pin") {
        const id = rnd(32);
        const secret = rnd(32);
        sv.pins.set(id, { verifier: b.verifier!, secret, tries: 0 });
        return { id, secret };
      }
      if (method === "POST" && path === "/api/device-pin/open") {
        const row = sv.pins.get(b.id!);
        if (!row || row.tries >= 5) throw new ApiError(410, "passcode off", { error: "passcode off", left: 0 });
        row.tries++;
        if (row.verifier !== b.verifier) {
          const left = 5 - row.tries;
          if (left <= 0) sv.pins.delete(b.id!);
          throw new ApiError(left <= 0 ? 410 : 403, "wrong passcode", { error: "wrong passcode", left });
        }
        row.tries = 0;
        if (!sv.rotate || b.next !== true) return { secret: row.secret };
        // #5221: the right passcode replaces the server's half and the id
        const next = { id: rnd(32), secret: rnd(32) };
        sv.pins.delete(b.id!);
        sv.pins.set(next.id, { verifier: row.verifier, secret: next.secret, tries: 0 });
        return { secret: row.secret, next };
      }
      if (method === "DELETE" && path.startsWith("/api/device-pin/")) {
        if (!sv.pins.delete(path.slice("/api/device-pin/".length))) throw new ApiError(404, "not found");
        return { ok: true };
      }
      throw new ApiError(404, "not found");
    },
  };
  return sv;
}
type Server = ReturnType<typeof fakeServer>;

function clientOn(sv: Server): CapClient {
  const c = new CapClient(ORIGIN);
  Object.assign(c, { request: sv.handle });
  return c;
}

/** A client with an open, bound session (as after a sign-in with bindSessions). */
async function opened(sv: Server, over: Partial<KeptSession> = {}) {
  const c = clientOn(sv);
  const pair = (await newSessionKey()).keys;
  const s: KeptSession = { v: 1, origin: ORIGIN, token: `tok-${rnd(32)}`, accountId: "acct-1", ak: rnd(32), vk: rnd(32), kdf: { m: 65536, t: 3, p: 1 }, sk: rnd(32), vaults: [], dk: null, bound: true, ...over };
  expect(c.restoreSession(s, s.bound ? pair : null)).toBe(true);
  return { c, s, pair };
}

/** The device after a restart: the same storage, a new client and a new QuickLock. */
function restart(st: Store, sv: Server) {
  const c = clientOn(sv);
  return { c, q: new QuickLock(st, c, SLOT) };
}

/** An open vault with a passcode, then locked: what a start finds. */
async function lockedWith(pin: string) {
  const sv = fakeServer();
  const st = memStore();
  const { c, s, pair } = await opened(sv);
  const q = new QuickLock(st, c, SLOT);
  await q.save(null);
  await q.setPasscode(pin);
  const sealed = q.lock();
  c.lock();
  expect(await sealed).toBe(true);
  return { sv, st, s, pair };
}

/** Every string anywhere in a value (a CryptoKey has none that can be read). */
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (v && typeof v === "object" && !(v instanceof CryptoKey)) for (const x of Object.values(v)) strings(x, out);
  return out;
}
const hasBytes = (hay: Uint8Array, needle: Uint8Array) => {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
};
const utf = (s: string) => new TextEncoder().encode(s);
/** No stored string holds `secret`, as text or as bytes behind base64url. */
function expectAbsent(st: Store, secret: string) {
  for (const [id, v] of st.m) {
    for (const s of [id, ...strings(v)]) {
      expect(s.includes(secret)).toBe(false);
      let raw: Uint8Array | null = null;
      try {
        raw = fromB64url(s);
      } catch {}
      if (raw) expect(hasBytes(raw, utf(secret))).toBe(false);
    }
  }
}
const unsealWith = async (key: CryptoKey, ad: string, s: { iv: string; ct: string }) =>
  new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(fromB64url(s.iv)), additionalData: utf(ad) }, key, new Uint8Array(fromB64url(s.ct))));

describe("kept open on the device", () => {
  it("save, then a restart opens the same session without the key made from the master password", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s, pair } = await opened(sv);
    await new QuickLock(st, c, SLOT).save(null);
    expect(sv.keeps).toBe(1);

    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("open");
    expect(b.c.exportSession()).toEqual({ ...s, ak: null });
    expect(b.c.sessionKey?.privateKey).toBe(pair.privateKey);
    expect(b.c.unlockedByPassword).toBe(false);
    expect(await b.q.hasPasscode()).toBe(false);
  });

  it("asks the server to keep the session once per token, and again when it got no answer", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    sv.failKeep = "down";
    await q.save(null);
    expect(sv.keeps).toBe(0);
    expect(st.rec()?.open).toBeTruthy();
    sv.failKeep = 503;
    await q.save(null);
    expect(sv.keeps).toBe(0);
    sv.failKeep = null;
    await q.save(null);
    await q.save(null);
    await restart(st, sv).q.restore();
    expect(sv.keeps).toBe(1);
    // an older server (404) has answered: not asked on every save
    const old = fakeServer();
    const st2 = memStore();
    const o = await opened(old);
    old.failKeep = 404;
    const q2 = new QuickLock(st2, o.c, SLOT);
    await q2.save(null);
    await q2.save(null);
    expect(old.calls.filter((x) => x.endsWith("/keep"))).toHaveLength(1);
    // a new token (the master password renewed the session) is asked for again
    c.token = `tok-${rnd(32)}`;
    await q.save(null);
    expect(sv.keeps).toBe(2);
  });

  it("a session that is not bound to a device key, and a locked client, leave nothing", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv, { bound: false });
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    expect(st.m.size).toBe(0);
    expect(sv.calls).toEqual([]);
    await expect(q.setPasscode("1234")).rejects.toThrow("cannot be kept");
    expect(await q.lock()).toBe(false);
    expect(await restart(st, sv).q.restore()).toBe("none");

    const two = await opened(sv);
    const q2 = new QuickLock(st, two.c, SLOT);
    two.c.lock();
    await q2.save(null);
    expect(st.rec()).toBeUndefined();
  });

  it("past its time without a passcode: nothing opens and the copy is dropped", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    await new QuickLock(st, c, SLOT).save(1_000_000 + HOUR, 1_000_000);
    const early = restart(st, sv);
    expect(await early.q.restore(1_000_000)).toBe("open");
    const b = restart(st, sv);
    expect(await b.q.restore(1_000_000 + HOUR)).toBe("none");
    expect(b.c.exportSession()).toBeNull();
    expect(b.c.token).toBeNull();
    expect(st.rec()).toBeUndefined();
  });

  it("touch moves the time; it does nothing to a locked copy", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(1000, 0);
    await q.touch(5000, 500);
    expect(st.rec()?.until).toBe(5000);
    expect(await restart(st, sv).q.restore(4000)).toBe("open");
    await q.setPasscode("0000");
    const sealed = q.lock();
    c.lock();
    await sealed;
    await q.touch(9000);
    expect(st.rec()?.until).toBeNull();
    expect(st.rec()?.open).toBeUndefined();
  });

  it("a copy under another account's name, or without this device's wrap key, opens nothing", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    await new QuickLock(st, c, SLOT).save(null);
    const rec = st.m.get(AD);

    const other = quickSlot(ORIGIN, "someone-else@example.test");
    st.m.set(`cap-quick ${other}`, rec);
    const c2 = clientOn(sv);
    expect(await new QuickLock(st, c2, other).restore()).toBe("none");
    expect(c2.exportSession()).toBeNull();
    expect(st.m.has(`cap-quick ${other}`)).toBe(false);

    const elsewhere = memStore();
    elsewhere.m.set(AD, rec);
    const c3 = clientOn(sv);
    expect(await new QuickLock(elsewhere, c3, SLOT).restore()).toBe("none");
    expect(c3.token).toBeNull();
    expect(quickSlot(ORIGIN, "  Quick@Example.Test ")).toBe(SLOT);
  });
});

describe("locked with four digits", () => {
  it("past its time with a passcode: the start finds it locked, the digits open it", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s, pair } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(2_000_000, 1_000_000);
    await q.setPasscode("4821");
    expect(await q.hasPasscode()).toBe(true);

    const b = restart(st, sv);
    expect(await b.q.restore(2_000_000)).toBe("passcode");
    expect(b.c.exportSession()).toBeNull();
    // the token is back, so the master password can renew this session
    expect(b.c.token).toBe(s.token);
    expect(b.c.sessionKey?.privateKey).toBe(pair.privateKey);
    expect(st.rec()?.open).toBeUndefined();
    expect(st.rec()?.locked).toBeTruthy();

    // once sealed it stays sealed, whatever the clock says later
    const back = restart(st, sv);
    expect(await back.q.restore(0)).toBe("passcode");
    expect(back.c.exportSession()).toBeNull();

    expect(await b.q.openWithPasscode("4821", 3_000_000, 2_000_000)).toEqual({ ok: true });
    expect(b.c.exportSession()).toEqual({ ...s, ak: null });
    expect(st.rec()).toMatchObject({ until: 3_000_000 });
    expect(st.rec()?.locked).toBeUndefined();
    const again = restart(st, sv);
    expect(await again.q.restore(2_500_000)).toBe("open");
    expect(await again.q.hasPasscode()).toBe(true);
  });

  it("lock() seals with a passcode and drops everything without one", async () => {
    const { sv, st, s } = await lockedWith("1357");
    expect(st.rec()?.open).toBeUndefined();
    const b = restart(st, sv);
    expect(await b.q.lock()).toBe(true); // already sealed
    expect(await b.q.restore()).toBe("passcode");
    expect(await b.q.openWithPasscode("1357", null)).toEqual({ ok: true });
    expect(b.c.exportSession()?.vk).toBe(s.vk);

    const sv2 = fakeServer();
    const st2 = memStore();
    const { c } = await opened(sv2);
    const q = new QuickLock(st2, c, SLOT);
    await q.save(null);
    const sealed = q.lock();
    c.lock();
    expect(await sealed).toBe(false);
    expect(st2.rec()).toBeUndefined();
    expect(await q.lock()).toBe(false);
  });

  it("a save under way when the vault locks does not write the open copy back", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("2468");

    let go = () => {};
    st.gate = new Promise<void>((ok) => (go = ok));
    const saving = q.save(null); // its write waits on the slow disk
    const sealed = q.lock();
    c.lock();
    const late = q.save(null); // after the lock: the client is locked, nothing to keep
    const touched = q.touch(123);
    st.gate = null;
    go();
    await Promise.all([saving, late, touched]);
    expect(await sealed).toBe(true);
    expect(st.rec()?.open).toBeUndefined();
    expect(st.rec()?.locked).toBeTruthy();
    expect(st.rec()?.until).toBeNull();
    expect(await restart(st, sv).q.restore()).toBe("passcode");
  });

  it("a passcode set while the vault locks is the one that opens it; a lock after the client is locked drops the copy", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    const setting = q.setPasscode("9753");
    const sealed = q.lock();
    c.lock();
    await setting;
    expect(await sealed).toBe(true);
    expect(await restart(st, sv).q.openWithPasscode("9753", null)).toEqual({ ok: true });

    // lock() called too late (the client's keys are already gone): the open copy must not stay
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("open");
    b.c.lock();
    expect(await b.q.lock()).toBe(false);
    expect(st.rec()).toBeUndefined();
  });

  it("a wrong passcode tells how many tries are left and changes nothing", async () => {
    const { sv, st, s } = await lockedWith("1111");
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("passcode");
    const before = clone(st.rec());
    for (const left of [4, 3, 2]) {
      expect(await b.q.openWithPasscode("2222", null)).toEqual({ ok: false, left });
      expect(b.c.exportSession()).toBeNull();
      expect(st.rec()).toEqual(before);
    }
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: true });
    expect(b.c.exportSession()?.vk).toBe(s.vk);
    // the right one cleared the count
    const sealed = b.q.lock();
    b.c.lock();
    await sealed;
    expect(await b.q.openWithPasscode("3333", null)).toEqual({ ok: false, left: 4 });
  });

  it("five wrong in a row: everything kept is dropped, and the right digits open nothing", async () => {
    const { sv, st, s } = await lockedWith("1111");
    const b = restart(st, sv);
    await b.q.restore();
    for (const left of [4, 3, 2, 1]) expect(await b.q.openWithPasscode("9999", null)).toEqual({ ok: false, left });
    expect(await b.q.openWithPasscode("9999", null)).toEqual({ ok: false, left: 0 });
    expect(st.rec()).toBeUndefined();
    expect(sv.pins.size).toBe(0);
    expect(b.c.exportSession()).toBeNull();
    // the session itself goes on: the master password renews it
    expect(b.c.token).toBe(s.token);
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: false, left: 0 });
    expect(await b.q.hasPasscode()).toBe(false);
    expect(await restart(st, sv).q.restore()).toBe("none");
  });

  it("the passcode is checked without a start (restore) first too", async () => {
    const { sv, st, s } = await lockedWith("5555");
    const b = restart(st, sv);
    expect(await b.q.openWithPasscode("5555", null)).toEqual({ ok: true });
    expect(b.c.token).toBe(s.token);
  });

  it("no connection, a server error or a limit: it throws and changes nothing", async () => {
    const { sv, st } = await lockedWith("1212");
    const b = restart(st, sv);
    await b.q.restore();
    const before = clone(st.rec());
    for (const f of ["down", 500, 503, 429, 403] as const) {
      sv.fail = f;
      await expect(b.q.openWithPasscode("1212", null)).rejects.toThrow();
      expect(st.rec()).toEqual(before);
      expect(b.c.exportSession()).toBeNull();
    }
    sv.fail = null;
    expect([...sv.pins.values()][0]!.tries).toBe(0);
    // the queue goes on after a failure
    expect(await b.q.openWithPasscode("1212", null)).toEqual({ ok: true });
  });

  it("the session ended on the server (401): the copy and the token are dropped", async () => {
    const { sv, st } = await lockedWith("1212");
    const b = restart(st, sv);
    await b.q.restore();
    sv.fail = 401;
    expect(await b.q.openWithPasscode("1212", null)).toEqual({ ok: false, left: 0 });
    expect(st.rec()).toBeUndefined();
    expect(b.c.token).toBeNull();
    expect(b.c.exportSession()).toBeNull();
  });

  it("only four digits are a passcode; nothing is sent for anything else", async () => {
    const { sv, st } = await lockedWith("1212");
    const b = restart(st, sv);
    const n = sv.calls.length;
    for (const bad of ["", "123", "12345", "12a4", " 1234", "1234\n", "１２３４", "-123"]) {
      await expect(b.q.openWithPasscode(bad, null)).rejects.toThrow("4 digits");
      await expect(b.q.setPasscode(bad)).rejects.toThrow("4 digits");
    }
    expect(sv.calls).toHaveLength(n);
    // locked: a passcode cannot be set without the open vault
    await expect(b.q.setPasscode("0000")).rejects.toThrow("cannot be kept");
    expect(sv.calls).toHaveLength(n);
  });
});

describe("what is kept", () => {
  it("open: the keys only under the wrap key, never the key made from the master password", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("7391");
    for (const secret of [s.ak!, s.vk, s.sk!, s.token]) expectAbsent(st, secret);
    expectAbsent(st, "7391");
    const wrap = st.m.get("wrap") as CryptoKey;
    expect(wrap.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", wrap)).rejects.toThrow();
    // whoever can use the wrap key on this device reads the open session: it has no ak in it
    const open = JSON.parse(await unsealWith(wrap, `${AD} open`, st.rec()!.open as never)) as KeptSession;
    expect(open.ak).toBeNull();
    expect(open.vk).toBe(s.vk);
    // what the server was sent: 32 bytes made from the digits, not the digits
    const row = [...sv.pins.values()][0]!;
    expect(fromB64url(row.verifier)).toHaveLength(32);
    expect(hasBytes(fromB64url(row.verifier), utf("7391"))).toBe(false);
  });

  it("locked: the wrap key alone gives the token and a second seal, no vault key", async () => {
    const { sv, st, s } = await lockedWith("7391");
    const rec = st.rec()!;
    expect(Object.keys(rec).sort()).toEqual(["kept", "locked", "pin", "proof", "seen", "token", "until", "v"]);
    expect(Object.keys(rec.pin!).sort()).toEqual(["id", "kw", "salt"]);
    for (const secret of [s.ak!, s.vk, s.sk!, s.token]) expectAbsent(st, secret);
    expectAbsent(st, "7391");
    const wrap = st.m.get("wrap") as CryptoKey;
    expect(await unsealWith(wrap, `${AD} token`, rec.token as never)).toBe(s.token);
    const inner = await unsealWith(wrap, `${AD} locked`, rec.locked as never);
    expect(Object.keys(JSON.parse(inner) as object).sort()).toEqual(["ct", "iv"]);
    for (const secret of [s.ak!, s.vk, s.sk!]) expect(inner.includes(secret)).toBe(false);
    // the passcode's key is sealed under the vault key: the wrap key does not open it, and neither do the digits
    // without the server's half
    await expect(unsealWith(wrap, AD, rec.pin!.kw as never)).rejects.toThrow();
    const salt = new Uint8Array(fromB64url(rec.pin!.salt));
    const ikm = await crypto.subtle.importKey("raw", utf("7391"), "HKDF", false, ["deriveBits"]);
    for (const info of ["cap-quick key", "cap-quick verifier", "cap-quick open"]) {
      const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf(info) }, ikm, 256);
      const k = await crypto.subtle.importKey("raw", bits, "AES-GCM", false, ["decrypt"]);
      await expect(unsealWith(k, AD, JSON.parse(inner) as never)).rejects.toThrow();
    }
    expect(sv.pins.size).toBe(1);
  });

  it("each lock seals again without the digits, and the same digits go on opening", async () => {
    const { sv, st } = await lockedWith("6060");
    const b = restart(st, sv);
    for (let i = 0; i < 3; i++) {
      const sealedBefore = clone(st.rec()!.locked);
      expect(await b.q.openWithPasscode("6060", null)).toEqual({ ok: true });
      await b.q.save(null);
      const sealed = b.q.lock();
      b.c.lock();
      expect(await sealed).toBe(true);
      expect(st.rec()!.locked).not.toEqual(sealedBefore);
    }
    expect(sv.pins.size).toBe(1);
  });
});

describe("forgetting and changing", () => {
  it("forget drops the copy; forget(true) takes the server's half too", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1234");
    await q.forget();
    expect(st.rec()).toBeUndefined();
    expect(sv.pins.size).toBe(1);
    expect(await q.hasPasscode()).toBe(false);
    expect(await restart(st, sv).q.restore()).toBe("none");
    await q.forget(); // nothing there: no error

    await q.save(null);
    await q.setPasscode("1234");
    expect(sv.pins.size).toBe(2);
    sv.calls.length = 0;
    await q.forget(true);
    expect(st.rec()).toBeUndefined();
    expect(sv.calls).toEqual([expect.stringMatching(/^DELETE \/api\/device-pin\//)]);
    expect(sv.pins.size).toBe(1);
    // the wrap key stays: it opens nothing by itself
    expect([...st.m.keys()]).toEqual(["wrap"]);
  });

  it("forget(true) with no connection still drops the copy", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1234");
    sv.fail = "down";
    await q.forget(true);
    expect(st.rec()).toBeUndefined();
  });

  it("clearPasscode while open: the vault stays open, the next lock keeps nothing", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.clearPasscode(); // none set: nothing happens
    expect(sv.calls.filter((x) => x.startsWith("DELETE"))).toHaveLength(0);
    await q.setPasscode("1234");
    await q.clearPasscode();
    expect(await q.hasPasscode()).toBe(false);
    expect(sv.pins.size).toBe(0);
    expect(st.rec()?.pin).toBeUndefined();
    expect(await restart(st, sv).q.restore()).toBe("open");
    const sealed = q.lock();
    c.lock();
    expect(await sealed).toBe(false);
    expect(st.rec()).toBeUndefined();
  });

  it("clearPasscode while locked: nothing is left to open", async () => {
    const { sv, st } = await lockedWith("1234");
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("passcode");
    await b.q.clearPasscode();
    expect(st.rec()).toBeUndefined();
    expect(sv.pins.size).toBe(0);
    expect(await b.q.openWithPasscode("1234", null)).toEqual({ ok: false, left: 0 });
  });

  it("a changed passcode: the old digits are wrong, the new ones open, the old half is gone from the server", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1111");
    const first = st.rec()!.pin!.id;
    await q.setPasscode("2222");
    expect(st.rec()!.pin!.id).not.toBe(first);
    expect([...sv.pins.keys()]).toEqual([st.rec()!.pin!.id]);
    const sealed = q.lock();
    c.lock();
    expect(await sealed).toBe(true);
    const b = restart(st, sv);
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: false, left: 4 });
    expect(await b.q.openWithPasscode("2222", null)).toEqual({ ok: true });
    expect(b.c.exportSession()?.vk).toBe(s.vk);
  });

  it("setPasscode with no connection throws and keeps the old passcode", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1111");
    const before = clone(st.rec());
    sv.fail = "down";
    await expect(q.setPasscode("2222")).rejects.toThrow();
    expect(st.rec()).toEqual(before);
    sv.fail = null;
    const sealed = q.lock();
    c.lock();
    await sealed;
    expect(await restart(st, sv).q.openWithPasscode("1111", null)).toEqual({ ok: true });
  });

  it("opened with the master password while locked (a new token): the passcode goes on working", async () => {
    const { sv, st, s, pair } = await lockedWith("4040");
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("passcode");
    // what unlock() does: the same keys, a renewed token, the same device key
    const renewed = { ...s, token: `tok-${rnd(32)}` };
    expect(b.c.restoreSession(renewed, pair)).toBe(true);
    await b.q.save(null);
    expect(sv.keeps).toBe(2);
    expect(await b.q.hasPasscode()).toBe(true);
    expect(st.rec()?.locked).toBeUndefined();
    const sealed = b.q.lock();
    b.c.lock();
    expect(await sealed).toBe(true);
    const again = restart(st, sv);
    expect(await again.q.openWithPasscode("4040", null)).toEqual({ ok: true });
    expect(again.c.token).toBe(renewed.token);
  });

  it("a passcode made for another vault key is dropped by the next save, not kept as if it worked", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s, pair } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1234");
    // the account was recovered elsewhere: a new vault key, a new session on this device
    expect(c.restoreSession({ ...s, vk: rnd(32), token: `tok-${rnd(32)}` }, pair)).toBe(true);
    await q.save(null);
    expect(await q.hasPasscode()).toBe(false);
    expect(sv.pins.size).toBe(0);
    expect(st.rec()?.open).toBeTruthy();
    await q.setPasscode("5678");
    const sealed = q.lock();
    c.lock();
    expect(await sealed).toBe(true);
    expect(await restart(st, sv).q.openWithPasscode("5678", null)).toEqual({ ok: true });
  });

  it("a record that is not one of ours opens nothing", async () => {
    const sv = fakeServer();
    for (const junk of [{ v: 2 }, { v: 1 }, "text", { v: 1, proof: {}, token: { iv: "", ct: "" } }]) {
      const st = memStore();
      st.m.set(AD, junk);
      const b = restart(st, sv);
      expect(await b.q.restore()).toBe("none");
      expect(await b.q.openWithPasscode("1234", null)).toEqual({ ok: false, left: 0 });
      expect(await b.q.lock()).toBe(false);
    }
    // a record with neither an open nor a locked copy
    const { st, sv: sv2 } = await lockedWith("1234");
    const { locked: _, ...rest } = st.rec()!;
    st.m.set(AD, rest);
    expect(await restart(st, sv2).q.restore()).toBe("none");
    expect(st.rec()).toBeUndefined();
  });
});

// ---------- #5221: what a copy of the storage, the device's clock and a second page could do ----------
/** Everything the device keeps, as someone who copied the browser's data has it. */
const copyOf = (st: Store) => {
  const c = memStore();
  for (const [k, v] of st.m) c.m.set(k, clone(v));
  return c;
};

describe("#5221 a copy of the storage and the right passcode", () => {
  it("1: each right passcode replaces the server's half and the id; a copy taken before opens nothing and cannot use up the tries", async () => {
    const { sv, st, s } = await lockedWith("1111");
    const stolen = copyOf(st);
    const oldId = st.rec()!.pin!.id;
    const owner = restart(st, sv);
    expect(await owner.q.openWithPasscode("1111", null)).toEqual({ ok: true });
    const newId = st.rec()!.pin!.id;
    expect(newId).not.toBe(oldId);
    expect([...sv.pins.keys()]).toEqual([newId]);

    // the copy: wrong digits are not counted against the owner any more, and the right digits open nothing
    const thief = restart(stolen, sv);
    expect(await thief.q.openWithPasscode("2222", null)).toEqual({ ok: false, left: 0 });
    expect(sv.pins.get(newId)?.tries).toBe(0);
    const thief2 = restart(copyOf(stolen), sv);
    expect(await thief2.q.openWithPasscode("1111", null)).toEqual({ ok: false, left: 0 });
    expect(thief2.c.exportSession()).toBeNull();

    // the owner: the next lock seals under the new half, and the same digits go on opening, again and again
    for (let i = 0; i < 3; i++) {
      const sealed = owner.q.lock();
      owner.c.lock();
      expect(await sealed).toBe(true);
      const before = st.rec()!.pin!.id;
      expect(await owner.q.openWithPasscode("1111", null)).toEqual({ ok: true });
      expect(st.rec()!.pin!.id).not.toBe(before);
      expect(owner.c.exportSession()?.vk).toBe(s.vk);
    }
    expect(sv.pins.size).toBe(1);
  });

  it("1: with a copy, the tries no longer come back each time the owner opens", async () => {
    const { sv, st } = await lockedWith("1111");
    const stolen = copyOf(st);
    const thief = restart(stolen, sv);
    // before the owner comes back the copy has the five tries of anyone at the device, no more
    for (const left of [4, 3, 2, 1]) expect(await thief.q.openWithPasscode("0000", null)).toEqual({ ok: false, left });
    const owner = restart(st, sv);
    expect(await owner.q.openWithPasscode("1111", null)).toEqual({ ok: true });
    // before #5221 the copy had four new tries now; it has none, however often the owner opens
    for (let i = 0; i < 3; i++) {
      expect(await restart(copyOf(stolen), sv).q.openWithPasscode("0000", null)).toEqual({ ok: false, left: 0 });
      const sealed = owner.q.lock();
      owner.c.lock();
      await sealed;
      expect(await owner.q.openWithPasscode("1111", null)).toEqual({ ok: true });
    }
  });

  it("1: a server from before #5221 (no `next`) leaves the passcode as it is", async () => {
    const { sv, st } = await lockedWith("1111");
    sv.rotate = false;
    const id = st.rec()!.pin!.id;
    const b = restart(st, sv);
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: true });
    expect(st.rec()!.pin!.id).toBe(id);
    const sealed = b.q.lock();
    b.c.lock();
    await sealed;
    expect(await b.q.openWithPasscode("1111", null)).toEqual({ ok: true });
  });
});

describe("#5221 the time it locks, and the device's clock", () => {
  it("2: a clock set back before the last use does not open a copy that is past its time", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(10 * HOUR, 9 * HOUR);
    // used at 9:30 (a start), then the clock goes back to 9:00 and stays there past the deadline in real time
    expect(await restart(st, sv).q.restore(9.5 * HOUR)).toBe("open");
    expect(st.rec()!.seen).toBe(9.5 * HOUR);
    expect(await restart(st, sv).q.restore(9 * HOUR)).toBe("open");
    expect(st.rec()!.seen).toBe(9.5 * HOUR);
    // last used after the deadline (a sync wrote it at 10:05): the clock back at 9:00 opens nothing
    await q.save(10 * HOUR, 10 * HOUR + 300_000);
    const back = restart(st, sv);
    expect(await back.q.restore(9 * HOUR)).toBe("none");
    expect(back.c.exportSession()).toBeNull();
    expect(st.rec()).toBeUndefined();
  });

  it("2: a deadline that has passed is not moved by touch; expire() seals the copy while the app runs", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(10 * HOUR, 9 * HOUR);
    await q.setPasscode("2468");
    expect(await q.expire(9.5 * HOUR)).toBe(false);
    expect(st.rec()?.open).toBeTruthy();
    // the device slept past 10:00; the first input would have moved the deadline to 11:00
    await q.touch(11 * HOUR, 10 * HOUR + 1);
    expect(st.rec()?.until).toBe(10 * HOUR);
    expect(await q.expire(10 * HOUR + 1)).toBe(true);
    expect(st.rec()?.open).toBeUndefined();
    expect(st.rec()?.locked).toBeTruthy();
    for (const secret of [s.vk, s.sk!]) expectAbsent(st, secret);
    expect(await q.expire(10 * HOUR + 2)).toBe(false);
    // and without a passcode nothing is left
    const st2 = memStore();
    const two = await opened(sv);
    const q2 = new QuickLock(st2, two.c, SLOT);
    await q2.save(10 * HOUR, 9 * HOUR);
    expect(await q2.expire(10 * HOUR)).toBe(true);
    expect(st2.rec()).toBeUndefined();
  });
});

describe("#5221 two pages on the same storage", () => {
  it("8: after one page locks, the other page's save does not write the open copy back", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s, pair } = await opened(sv);
    const a = new QuickLock(st, c, SLOT);
    await a.save(null);
    await a.setPasscode("1357");
    // the second page starts from the same storage and has the vault open too
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("open");
    expect(await b.q.save(null)).toBe(true);

    const sealed = a.lock();
    c.lock();
    expect(await sealed).toBe(true);
    const locked = clone(st.rec());
    // the second page still holds the open session in memory: a sync there calls save()
    expect(await b.q.save(null)).toBe(false);
    await b.q.touch(5 * HOUR);
    expect(st.rec()).toEqual(locked);
    expect(st.rec()?.open).toBeUndefined();
    for (const secret of [s.vk, s.sk!]) expectAbsent(st, secret);

    // once that page is locked too and opened again (the digits), it keeps the session as before
    const sealedB = b.q.lock();
    b.c.lock();
    expect(await sealedB).toBe(true);
    expect(await b.q.openWithPasscode("1357", null)).toEqual({ ok: true });
    expect(await b.q.save(null)).toBe(true);
    expect(st.rec()?.open).toBeTruthy();
    expect(b.c.sessionKey?.privateKey).toBe(pair.privateKey);
  });

  it("8: locked without a passcode (the record is dropped): the other page cannot bring it back either", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const a = new QuickLock(st, c, SLOT);
    await a.save(null);
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("open");
    const sealed = a.lock();
    c.lock();
    expect(await sealed).toBe(false);
    expect(st.rec()).toBeUndefined();
    expect(await b.q.save(null)).toBe(false);
    expect(st.rec()).toBeUndefined();
    // a new sign-in (another token) on that page starts anew
    const fresh = await opened(sv);
    const q3 = new QuickLock(st, fresh.c, SLOT);
    expect(await q3.restore()).toBe("none");
    expect(await q3.save(null)).toBe(true);
    expect(st.rec()?.open).toBeTruthy();
  });

  it("8: a lock that lands between the other page's check and its write is sealed again", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s } = await opened(sv);
    const a = new QuickLock(st, c, SLOT);
    await a.save(null);
    await a.setPasscode("1357");
    const b = restart(st, sv);
    expect(await b.q.restore()).toBe("open");
    // the second page's write waits on the disk while the first page locks
    let open!: () => void;
    st.gate = new Promise<void>((ok) => (open = ok));
    const saving = b.q.save(null);
    await new Promise((r) => setTimeout(r, 5));
    st.gate = null;
    const sealed = a.lock();
    c.lock();
    expect(await sealed).toBe(true);
    open();
    expect(await saving).toBe(false);
    expect(st.rec()?.open).toBeUndefined();
    expect(st.rec()?.locked).toBeTruthy();
    for (const secret of [s.vk, s.sk!]) expectAbsent(st, secret);
  });
});

describe("#5221 sessions the server keeps for a device", () => {
  it("7: a new sign-in tells the server which kept session is over; the same session is not named", async () => {
    const sv = fakeServer();
    const st = memStore();
    const one = await opened(sv);
    await new QuickLock(st, one.c, SLOT).save(null);
    expect(sv.ended).toEqual([]);
    // signed in again (a new token) on the same device
    const two = await opened(sv);
    const q2 = new QuickLock(st, two.c, SLOT);
    expect(await q2.save(null)).toBe(true);
    expect(sv.ended).toEqual([one.s.token]);
    await q2.save(null);
    expect(sv.ended).toEqual([one.s.token]);
    expect(sv.keeps).toBe(2);
  });

  it("7: a lock that keeps nothing gives the session its usual lifetime back; with a passcode it stays kept", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    const sealed = q.lock();
    c.lock();
    expect(await sealed).toBe(false);
    expect(sv.unkeeps).toBe(1);
    const kept = await lockedWith("1111");
    expect(kept.sv.unkeeps).toBe(0);
    // no connection: the lock still drops the copy
    const three = await opened(sv);
    const st3 = memStore();
    const q3 = new QuickLock(st3, three.c, SLOT);
    await q3.save(null);
    sv.fail = "down";
    const s3 = q3.lock();
    three.c.lock();
    expect(await s3).toBe(false);
    expect(st3.rec()).toBeUndefined();
  });
});

describe("#5221 signing out", () => {
  it("5: signOut drops the copy and the server's half before the session ends, and drops the copy with no connection too", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c, s } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    await q.save(null);
    await q.setPasscode("1111");
    const order: string[] = [];
    Object.assign(c, {
      logout: async () => {
        // by now nothing is kept, and the server's half was asked away while the token still worked
        order.push(`logout rec=${st.rec() === undefined} pins=${sv.pins.size} token=${c.token === s.token}`);
        c.token = null;
        c.lock();
      },
    });
    await q.signOut();
    expect(order).toEqual(["logout rec=true pins=0 token=true"]);
    expect(st.rec()).toBeUndefined();
    for (const secret of [s.vk, s.sk!, s.token]) expectAbsent(st, secret);
    expect(await restart(st, sv).q.restore()).toBe("none");

    // no connection: the keys still leave the device, and the caller hears that the server was not reached
    const two = await opened(sv);
    const st2 = memStore();
    const q2 = new QuickLock(st2, two.c, SLOT);
    await q2.save(null);
    sv.fail = "down";
    Object.assign(two.c, {
      logout: async () => {
        throw new TypeError("fetch failed");
      },
    });
    await expect(q2.signOut()).rejects.toThrow("fetch failed");
    expect(st2.rec()).toBeUndefined();
  });

  it("#5133: a locked client has no session to keep: save answers null (not the false of a lock elsewhere)", async () => {
    const sv = fakeServer();
    const st = memStore();
    const { c } = await opened(sv);
    const q = new QuickLock(st, c, SLOT);
    c.lock();
    expect(await q.save(null)).toBeNull();
    expect(st.rec()).toBeUndefined();
  });
});
