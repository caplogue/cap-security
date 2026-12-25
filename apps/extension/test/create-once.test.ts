// #2446: the popup's new login against the background (fake browser, fake CapClient):
// a double click saves one item, an empty username is refused, a lock drops the draft.
import { beforeAll, describe, expect, it, vi } from "vitest";

const gates: Array<() => void> = [];
const tick = async () => {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
};

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    bindSessions = false;
    constructor(_server: string) {}
    async login() {
      // 監査 T-59: the background must ask for a session bound to a key of its own before signing in
      (globalThis as { __boundAtLogin?: boolean }).__boundAtLogin = this.bindSessions;
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    personalVaultId = "pv";
    async putItem(_id: string, _rev: number, _body: unknown) {
      const g = globalThis as { __puts?: unknown[] };
      (g.__puts ??= []).push(_body);
      await new Promise((r) => setTimeout(r, 20)); // a save takes a while: the second click lands meanwhile
      return 1;
    }
    async sync() {
      return {
        items: [{ vault_id: "pv", id: "a", revision: 1, updated_at: 1, deleted: false, body: { title: "Shop", url: "https://shop.example.com", password: "pw-secret" } }],
        cursors: { pv: 1 },
      };
    }
    lock() {}
    async logout() {}
  }
  return { ...real, CapClient: FakeClient };
});

// ---- a fake WebExtension API: every event records its listeners ----
const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const BASE = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
(globalThis as { chrome?: unknown }).chrome = {
  runtime: { id: "abcdefghijklmnopabcdefghijklmnop", getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({}) },
  storage: {
    local: { get: async () => ({ server: "https://vault.example.test", email: "a@example.test" }), set: async () => {} },
    session: { removed: [] as string[], remove: async (k: string) => void (globalThis as { __sessionRemoved?: string[] }).__sessionRemoved?.push(k) },
    onChanged: event("storage"),
  },
  permissions: { contains: async () => true },
  tabs: { query: async () => [{ id: 1, url: "https://shop.example.com/login", windowId: 1 }] },
  windows: { onRemoved: event("windowRemoved") },
  alarms: { create: () => {}, clear: async () => true, onAlarm: event("alarm") },
  idle: { setDetectionInterval: () => {}, onStateChanged: event("idle") },
  commands: { onCommand: event("command") },
  scripting: { getRegisteredContentScripts: async () => [], unregisterContentScripts: async () => {}, registerContentScripts: async () => {} },
};

let seq = 0;
const answers = new Map<number, { ok: boolean; result?: unknown; error?: string }>();
let onMessage: (msg: unknown) => unknown;
function call(req: Record<string, unknown>) {
  const s = ++seq;
  void onMessage({ seq: s, req });
  return s;
}
async function result(s: number) {
  for (let i = 0; i < 50 && !answers.has(s); i++) await tick();
  return answers.get(s)!;
}

beforeAll(async () => {
  await import("../src/background.ts");
  const port = {
    name: "cap-ui",
    sender: { id: "abcdefghijklmnopabcdefghijklmnop", url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
    postMessage: (m: { seq: number; ok: boolean; result?: unknown; error?: string }) => answers.set(m.seq, m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (msg: unknown) => unknown) => (onMessage = cb) },
    onDisconnect: { addListener: () => {} },
  };
  const { UI_PORT } = await import("../src/protocol.ts");
  port.name = UI_PORT;
  for (const cb of listeners.get("connect")!) cb(port);
});

(globalThis as { __sessionRemoved?: string[] }).__sessionRemoved = [];
const puts = () => (globalThis as { __puts?: unknown[] }).__puts ?? [];

describe("background: the popup's new login (#2446)", () => {
  it("unlocks", async () => {
    expect((await result(call({ op: "unlock", password: "master" }))).ok).toBe(true);
  });

  it("refuses a login with no username and no alias", async () => {
    const r = await result(call({ op: "create", title: "", username: " ", password: "p-1", alias: false, fill: false }));
    expect(r.ok).toBe(false);
    expect(puts()).toHaveLength(0);
  });

  it("two clicks with the same values save one item, with the username", async () => {
    const a = call({ op: "create", title: "Entra", username: "breakglass@example.com", password: "p-2", alias: false, fill: false });
    const b = call({ op: "create", title: "Entra", username: "breakglass@example.com", password: "p-2", alias: false, fill: false });
    const [ra, rb] = [await result(a), await result(b)];
    expect(ra.ok && rb.ok).toBe(true);
    expect(puts()).toHaveLength(1);
    expect((puts()[0] as { username?: string }).username).toBe("breakglass@example.com");
    expect((ra.result as { id: string }).id).toBe((rb.result as { id: string }).id);
    expect((globalThis as { __sessionRemoved?: string[] }).__sessionRemoved).toContain("newLoginDraft");
  });

  it("a different login right after is a new item", async () => {
    expect((await result(call({ op: "create", title: "Entra", username: "second@example.com", password: "p-2", alias: false, fill: false }))).ok).toBe(true);
    expect(puts()).toHaveLength(2);
  });

  it("lock drops the draft", async () => {
    (globalThis as { __sessionRemoved?: string[] }).__sessionRemoved = [];
    await result(call({ op: "lock" }));
    expect((globalThis as { __sessionRemoved?: string[] }).__sessionRemoved).toContain("newLoginDraft");
  });
});
