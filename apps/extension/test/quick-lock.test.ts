// #5169: the background with a vault that stays open: back after a restart, four digits after a lock, no time limit
// unless one is chosen, and the login filled when a sign-in page opens. QuickLock itself is tested in @cap/core.
import { beforeEach, describe, expect, it, vi } from "vitest";

const w = vi.hoisted(() => ({
  restore: "none" as "open" | "passcode" | "none",
  sync: "ok" as "ok" | "offline" | "ended",
  keyOnly: false,
  pin: null as string | null,
  left: 5,
  log: [] as string[],
  items: [] as unknown[],
}));

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    bindSessions = false;
    async login() {
      w.log.push("login");
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async accountStatus() {
      return { verified: true, verifyBy: null, keyOnly: w.keyOnly };
    }
    async sync() {
      if (w.sync === "offline") throw new TypeError("Failed to fetch");
      if (w.sync === "ended") throw new real.ApiError(401, "unauthorized");
      return { items: w.items, cursors: { pv: 1 } };
    }
    lock() {
      w.log.push("client.lock");
    }
    async logout() {}
  }
  class QuickLock {
    async restore() {
      return w.restore;
    }
    async save(until: number | null) {
      w.log.push(`save ${until === null ? "no limit" : "until"}`);
    }
    async touch() {}
    lock() {
      w.log.push("quick.lock");
      return Promise.resolve(w.pin !== null);
    }
    async hasPasscode() {
      return w.pin !== null;
    }
    async setPasscode(pin: string) {
      w.pin = pin;
    }
    async clearPasscode() {
      w.pin = null;
    }
    async openWithPasscode(pin: string) {
      if (pin === w.pin) return { ok: true };
      w.left--;
      return { ok: false, left: w.left };
    }
    async forget(server = false) {
      w.log.push(`forget${server ? " server" : ""}`);
      w.pin = null;
    }
  }
  return { ...real, CapClient: FakeClient, QuickLock, idbQuickStore: () => ({}) };
});

const login = (id: string, url: string, username: string) => ({ vault_id: "pv", id, revision: 1, updated_at: 1, deleted: false, body: { title: id, url, username, password: `pw-${id}` } });
const EXT = "abcdefghijklmnopabcdefghijklmnop";
const BASE = `chrome-extension://${EXT}`;
const PAGE = "https://shop.example.com/login";
const tick = async () => {
  for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 0));
};

/** One start of the background (a restart of the browser is another one). */
async function start(stored: Record<string, unknown> = {}) {
  vi.resetModules();
  const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
  const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
  const filled: { frame: number; args: unknown[] }[] = [];
  const local: Record<string, unknown> = { server: "https://vault.example.test", email: "a@example.test", ...stored };
  (globalThis as { chrome?: unknown }).chrome = {
    runtime: { id: EXT, getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), onMessage: event("message"), getPlatformInfo: async () => ({}) },
    storage: { local: { get: async () => ({ ...local }), set: async (v: object) => void Object.assign(local, v) }, onChanged: event("storage") },
    permissions: { contains: async () => true },
    tabs: { query: async () => [{ id: 1, url: PAGE, windowId: 1 }], get: async () => ({ id: 1, url: PAGE, windowId: 1 }) },
    windows: { onRemoved: event("windowRemoved") },
    alarms: { create: () => {}, clear: async () => true, onAlarm: event("alarm") },
    idle: { setDetectionInterval: () => {}, onStateChanged: event("idle"), queryState: async () => "idle" },
    commands: { onCommand: event("command") },
    scripting: {
      getRegisteredContentScripts: async () => [],
      unregisterContentScripts: async () => {},
      registerContentScripts: async () => {},
      executeScript: async (o: { target: { frameIds?: number[] }; files?: string[]; func?: unknown; args?: unknown[] }) => {
        if (o.files) return [];
        if (o.args) {
          filled.push({ frame: o.target.frameIds![0]!, args: o.args });
          return [{ frameId: o.target.frameIds![0]!, result: { ok: true, filled: 2 } }];
        }
        const probe = (frameId: number, origin: string) => ({ frameId, result: { url: `${origin}/login`, top: frameId === 0, usernames: 1, passwords: 1, codes: 0, cards: 0, addresses: 0 } });
        return [probe(0, "https://shop.example.com"), probe(4, "https://evil.example.net")];
      },
    },
  };
  await import("../src/background.ts");
  const { INLINE_PORT, UI_PORT } = await import("../src/protocol.ts");
  let onMessage!: (m: unknown) => unknown;
  const answers = new Map<number, { ok: boolean; result?: unknown; error?: string }>();
  for (const cb of listeners.get("connect")!)
    cb({
      name: UI_PORT,
      sender: { id: EXT, url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
      postMessage: (m: { seq: number; ok: boolean }) => answers.set(m.seq, m),
      disconnect: () => {},
      onMessage: { addListener: (cb2: (m: unknown) => unknown) => (onMessage = cb2) },
      onDisconnect: { addListener: () => {} },
    });
  let seq = 0;
  const ask = async (req: Record<string, unknown>) => {
    const s = ++seq;
    void onMessage({ seq: s, req });
    for (let i = 0; i < 20 && !answers.has(s); i++) await tick();
    return answers.get(s)!;
  };
  const state = async () => (await ask({ op: "state" })).result as { unlocked: boolean; passcode?: boolean; waiting?: boolean };
  const page = async (inline: Record<string, unknown>, url = PAGE, frameId = 0) => {
    // one short-lived port per question, as inline.ts does
    let out: { result?: unknown } | undefined;
    let send: ((m: unknown) => unknown) | undefined;
    for (const cb of listeners.get("connect")!)
      cb({
        name: INLINE_PORT,
        sender: { id: EXT, url, origin: new URL(url).origin, frameId, tab: { id: 1, url: PAGE } },
        postMessage: (m: { result?: unknown }) => (out = m),
        disconnect: () => {},
        onMessage: { addListener: (cb2: (m: unknown) => unknown) => (send = cb2) },
        onDisconnect: { addListener: () => {} },
      });
    send?.({ seq: 1, ...inline });
    for (let i = 0; i < 20 && !out; i++) await tick();
    return out?.result;
  };
  const alarm = async () => {
    for (const cb of listeners.get("alarm")!) cb({ name: "autolock" });
    await tick();
  };
  return { ask, state, page, alarm, filled, local };
}

beforeEach(() => {
  Object.assign(w, { restore: "none", sync: "ok", keyOnly: false, pin: null, left: 5, log: [], items: [login("a", "https://shop.example.com", "alice")] });
});

describe("staying open (#5169)", () => {
  it("unlocked once: kept with no limit, and a day without use does not lock", async () => {
    const b = await start();
    expect((await b.ask({ op: "unlock", password: "m" })).ok).toBe(true);
    await tick();
    expect(w.log).toContain("save no limit");
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 86_400_000);
    await b.alarm();
    vi.restoreAllMocks();
    expect((await b.state()).unlocked).toBe(true);
  });
  it("after a restart it is open again without a password", async () => {
    w.restore = "open";
    const b = await start();
    expect((await b.state()).unlocked).toBe(true);
    expect(w.log).not.toContain("login");
  });
  it("no connection at the restart: nothing is dropped, and it opens when the connection is back", async () => {
    w.restore = "open";
    w.sync = "offline";
    const b = await start();
    expect(await b.state()).toMatchObject({ unlocked: false, waiting: true });
    expect(w.log.filter((l) => /lock|forget/.test(l))).toEqual([]);
    w.sync = "ok";
    expect((await b.state()).unlocked).toBe(true);
  });
  it("the session ended on the server: dropped, the master password is needed", async () => {
    w.restore = "open";
    w.sync = "ended";
    const b = await start();
    const st = await b.state();
    expect(st.unlocked).toBe(false);
    expect(st.waiting).toBeUndefined();
    expect(w.log).toContain("forget");
  });
  it("the chosen time locks", async () => {
    const b = await start({ lockAfter: 5 });
    await b.ask({ op: "unlock", password: "m" });
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 5 * 60_000 + 1);
    await b.alarm();
    vi.restoreAllMocks();
    expect((await b.state()).unlocked).toBe(false);
    expect(w.log).toContain("quick.lock");
  });
  it("an account that opens only with a security key keeps nothing and takes no passcode", async () => {
    w.keyOnly = true;
    const b = await start();
    await b.ask({ op: "unlock", password: "m" });
    await tick();
    expect(w.log).toContain("forget server");
    expect(w.log.some((l) => l.startsWith("save"))).toBe(false);
    expect((await b.ask({ op: "passcodeSet", pin: "1234" })).ok).toBe(false);
  });
});

describe("the four-digit passcode (#5169)", () => {
  it("locks, refuses wrong digits, opens with the right ones", async () => {
    const b = await start();
    await b.ask({ op: "unlock", password: "m" });
    expect((await b.ask({ op: "passcodeSet", pin: "1234" })).ok).toBe(true);
    await b.ask({ op: "lock" });
    expect(await b.state()).toMatchObject({ unlocked: false, passcode: true });
    expect((await b.ask({ op: "passcode", pin: "9999" })).result).toEqual({ ok: false, left: 4 });
    expect((await b.state()).unlocked).toBe(false);
    expect((await b.ask({ op: "passcode", pin: "1234" })).result).toEqual({ ok: true });
    expect((await b.state()).unlocked).toBe(true);
    expect(w.log.filter((l) => l === "login").length).toBe(1);
  });
  it("after the last wrong try only the master password is offered", async () => {
    w.restore = "passcode";
    w.pin = "1234";
    w.left = 1;
    const b = await start();
    expect((await b.state()).passcode).toBe(true);
    expect((await b.ask({ op: "passcode", pin: "0000" })).result).toEqual({ ok: false, left: 0 });
    expect((await b.state()).passcode).toBeUndefined();
  });
  it("only four digits are a passcode", async () => {
    const b = await start();
    await b.ask({ op: "unlock", password: "m" });
    // a malformed request is dropped without an answer, so only what was kept is looked at
    await Promise.all(["123", "12345", "abcd", ""].map((pin) => b.ask({ op: "passcodeSet", pin })));
    expect(w.pin).toBeNull();
  });
});

describe("filled when the page opens (#5169)", () => {
  it("the one saved login goes into the frame that asked", async () => {
    const b = await start();
    await b.ask({ op: "unlock", password: "m" });
    expect(await b.page({ op: "auto" })).toMatchObject({ ok: true });
    expect(b.filled).toEqual([{ frame: 0, args: ["alice", "pw-a", "https://shop.example.com", "fillEmpty"] }]);
  });
  it("never into another site's frame, a locked vault, or with the setting off", async () => {
    const b = await start();
    await b.page({ op: "auto" });
    await b.ask({ op: "unlock", password: "m" });
    await b.page({ op: "auto" }, "https://evil.example.net/login", 4);
    b.local.autofill = false;
    await b.page({ op: "auto" });
    expect(b.filled).toEqual([]);
  });
  it("several logins: none until one was picked, then that one", async () => {
    w.items = [login("a", "https://shop.example.com", "alice"), login("b", "https://shop.example.com", "bob")];
    const b = await start();
    await b.ask({ op: "unlock", password: "m" });
    await b.page({ op: "auto" });
    expect(b.filled).toEqual([]);
    await b.page({ op: "pick", id: "pv/b" });
    await b.page({ op: "auto" });
    expect(b.filled.map((f) => [f.args[0], f.args[3]])).toEqual([["bob", "fill"], ["bob", "fillEmpty"]]);
  });
});
