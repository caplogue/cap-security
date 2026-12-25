// 監査 T-29: while a sign-in waits for approval in a tab, the extension shows the number to pick
// on that page: on the toolbar button (the popup closes when the tab opens) and in the popup's state.
import { beforeAll, describe, expect, it, vi } from "vitest";

const gates: Array<() => void> = [];
const held = () => new Promise<void>((r) => gates.push(r));
const release = () => gates.splice(0).forEach((r) => r());
const tick = async () => {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
};
const opened: string[] = [];
let badge = "";
let title = "";

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    constructor(_server: string) {}
    async login(_e: string, _p: string, opts: { secondFactor?: (step: unknown) => Promise<unknown> }) {
      await opts.secondFactor!({
        challengeId: "c", kinds: ["security_key"], options: {}, approveUrl: "https://vault.example.test/#approve=abc", match: 42,
        finish: async () => ({}), finishCode: async () => ({}),
        poll: async () => {
          await held();
          return {};
        },
      });
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async sync() {
      return { items: [], cursors: { pv: 1 } };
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
  tabs: { query: async () => [{ id: 1, url: "https://shop.example.com/login", windowId: 1 }], create: async (t: { url: string }) => void opened.push(t.url) },
  action: {
    setBadgeText: async (d: { text: string }) => void (badge = d.text),
    setBadgeBackgroundColor: async () => {},
    setTitle: async (d: { title: string }) => void (title = d.title),
  },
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

describe("background: approve in a tab with number matching", () => {
  it("shows the number on the toolbar button and in the state, then clears it", async () => {
    const u = call({ op: "unlock", password: "master" });
    await tick();
    expect(opened).toEqual(["https://vault.example.test/#approve=abc"]);
    expect(badge).toBe("42");
    expect(title).toContain("pick 42");
    const st = await result(call({ op: "state" }));
    expect((st.result as { approveMatch?: number }).approveMatch).toBe(42);
    release();
    expect((await result(u)).ok).toBe(true);
    expect(badge).toBe("");
    const after = await result(call({ op: "state" }));
    expect((after.result as { approveMatch?: number }).approveMatch).toBeUndefined();
  });
});
