// The background under Safari's API surface: `browser` only (no `chrome`), no idle,
// no offscreen and no getContexts, pages at safari-web-extension://. It must load,
// unlock, and still lock through the auto-lock alarm (Safari's only time-based lock).
import { beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    constructor(_server: string) {}
    async login() {
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async sync() {
      return { items: [{ vault_id: "pv", id: "a", revision: 1, updated_at: 1, deleted: false, body: { title: "Shop", url: "https://shop.example.com", password: "pw" } }], cursors: { pv: 1 } };
    }
    lock() {}
    async logout() {}
  }
  return { ...real, CapClient: FakeClient };
});

const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const ID = "8F3A2C1D-1111-4222-8333-944455566677";
const BASE = `safari-web-extension://${ID}`;
const alarms: string[] = [];
const stored: Record<string, unknown> = {};
(globalThis as { browser?: unknown }).browser = {
  runtime: { id: ID, getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({ os: "mac" }) },
  storage: { local: { get: async () => ({ server: "https://vault.example.test", email: "a@example.test", ...stored }), set: async () => {} }, onChanged: event("storage") },
  permissions: { contains: async () => true },
  tabs: { query: async () => [{ id: 1, url: "https://shop.example.com/login", windowId: 1 }] },
  windows: { onRemoved: event("windowRemoved") },
  alarms: { create: (name: string) => void alarms.push(name), clear: async () => true, onAlarm: event("alarm") },
  commands: { onCommand: event("command") },
  scripting: { getRegisteredContentScripts: async () => [], unregisterContentScripts: async () => {}, registerContentScripts: async () => {} },
};
delete (globalThis as { chrome?: unknown }).chrome;

let seq = 0;
const answers = new Map<number, { ok: boolean; result?: unknown; error?: string }>();
let onMessage: (msg: unknown) => unknown;
const tick = async () => {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
};
async function ask(req: Record<string, unknown>) {
  const s = ++seq;
  void onMessage({ seq: s, req });
  for (let i = 0; i < 50 && !answers.has(s); i++) await tick();
  return answers.get(s)!;
}

beforeAll(async () => {
  await import("../src/background.ts");
  const { UI_PORT } = await import("../src/protocol.ts");
  const port = {
    name: UI_PORT,
    sender: { id: ID, url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
    postMessage: (m: { seq: number; ok: boolean; result?: unknown; error?: string }) => answers.set(m.seq, m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (msg: unknown) => unknown) => (onMessage = cb) },
    onDisconnect: { addListener: () => {} },
  };
  for (const cb of listeners.get("connect")!) cb(port);
});

describe("background on Safari (no idle, no offscreen)", () => {
  it("loads without the idle API and accepts its own popup", () => {
    expect(listeners.get("idle")).toBeUndefined();
    expect(listeners.get("alarm")?.length).toBe(1);
  });

  it("stays open for ever unless a time is chosen; then the alarm locks after it", async () => {
    expect((await ask({ op: "unlock", password: "master" })).ok).toBe(true);
    expect(((await ask({ op: "state" })).result as { unlocked: boolean }).unlocked).toBe(true);
    expect(alarms).toContain("autolock");
    // the alarm before the time is up keeps the vault open
    for (const cb of listeners.get("alarm")!) cb({ name: "autolock" });
    expect(((await ask({ op: "state" })).result as { unlocked: boolean }).unlocked).toBe(true);
    const open = async () => ((await ask({ op: "state" })).result as { unlocked: boolean }).unlocked;
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 30 * 24 * 60 * 60 * 1000);
    for (const cb of listeners.get("alarm")!) cb({ name: "autolock" });
    await tick();
    expect(await open()).toBe(true);
    stored.lockAfter = 15;
    for (const cb of listeners.get("storage")!) cb({ lockAfter: { newValue: 15 } }, "local");
    vi.spyOn(Date, "now").mockReturnValue(now + 30 * 24 * 60 * 60 * 1000 + 15 * 60 * 1000 + 1);
    for (const cb of listeners.get("alarm")!) cb({ name: "autolock" });
    await tick();
    vi.restoreAllMocks();
    expect(((await ask({ op: "state" })).result as { unlocked: boolean }).unlocked).toBe(false);
  });
});
