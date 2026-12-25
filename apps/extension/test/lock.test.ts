// The background against a fake browser and a fake CapClient whose network
// calls wait until the test releases them. Locking while an unlock or a sync is
// still in flight must leave the vault locked and nothing decrypted reachable.
import { beforeAll, describe, expect, it, vi } from "vitest";

const gates: Array<() => void> = [];
const held = () => new Promise<void>((r) => gates.push(r));
const release = () => gates.splice(0).forEach((r) => r());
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
    async sync() {
      await held();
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
  storage: { local: { get: async () => ({ server: "https://vault.example.test", email: "a@example.test" }), set: async () => {} }, onChanged: event("storage") },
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

describe("background: lock while a request is in flight", () => {
  it("lock during unlock (sync still running) leaves the vault locked", async () => {
    const u = call({ op: "unlock", password: "master" });
    await tick();
    expect((await result(call({ op: "lock" }))).ok).toBe(true);
    release();
    expect((await result(u)).ok).toBe(false);
    const st = await result(call({ op: "state" }));
    expect((st.result as { unlocked: boolean }).unlocked).toBe(false);
  });

  it("lock during a page sync: the popup gets no items after the lock", async () => {
    const u = call({ op: "unlock", password: "master" });
    await tick();
    release();
    expect((await result(u)).ok).toBe(true);
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 60_000); // force the page op to sync again
    const p = call({ op: "page" });
    await tick();
    await result(call({ op: "lock" }));
    release();
    const r = await result(p);
    vi.restoreAllMocks();
    expect(r.ok).toBe(false);
    expect(JSON.stringify(r)).not.toContain("Shop");
  });

  it("signs in with a session bound to this background (監査 T-59: bindSessions on before login)", () => {
    expect((globalThis as { __boundAtLogin?: boolean }).__boundAtLogin).toBe(true);
  });
});
