// 監査 T-10 in the extension: when core finds that the server served an older
// copy of a vault, the background locks at once, nothing from that copy reaches
// the popup, and the popup is told why (state.rollback / the error text).
import { beforeAll, describe, expect, it, vi } from "vitest";
import { manifestSeqsIn, ROLLBACK_TEXT } from "../src/rollback.ts";

const tick = async () => {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
};

/** what the fake server does on the next sync */
let mode: "ok" | "rollback" = "ok";

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    manifestSeqs: unknown = null;
    deviceKeys: unknown = null;
    locks = 0;
    constructor(_server: string) {}
    async login() {
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async sync() {
      if (mode === "rollback") throw new real.RollbackDetected("pv", "seq");
      return {
        items: [{ vault_id: "pv", id: "a", revision: 1, updated_at: 1, deleted: false, body: { title: "Shop", url: "https://shop.example.com", password: "pw-secret" } }],
        cursors: { pv: 1 },
      };
    }
    lock() {
      this.locks++;
    }
    async logout() {}
  }
  return { ...real, CapClient: FakeClient };
});

const store = new Map<string, unknown>([
  ["server", "https://vault.example.test"],
  ["email", "a@example.test"],
]);
const local = {
  get: async (keys: string[]) => Object.fromEntries(keys.filter((k) => store.has(k)).map((k) => [k, store.get(k)])),
  set: async (o: Record<string, unknown>) => void Object.entries(o).forEach(([k, v]) => store.set(k, v)),
  remove: async (k: string | string[]) => void [k].flat().forEach((x) => store.delete(x)),
};

const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const BASE = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
(globalThis as { chrome?: unknown }).chrome = {
  runtime: { id: "abcdefghijklmnopabcdefghijklmnop", getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({}) },
  storage: { local, onChanged: event("storage") },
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
    sender: { id: "abcdefghijklmnopabcdefghijklmnop", url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
    postMessage: (m: { seq: number; ok: boolean; result?: unknown; error?: string }) => answers.set(m.seq, m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (msg: unknown) => unknown) => (onMessage = cb) },
    onDisconnect: { addListener: () => {} },
  };
  for (const cb of listeners.get("connect")!) cb(port);
});

describe("manifest seqs in storage.local", () => {
  it("keeps one number per server and vault", async () => {
    const a = manifestSeqsIn(local, "https://a.example");
    const b = manifestSeqsIn(local, "https://b.example");
    expect(await a.get("v1")).toBeNull();
    await a.set("v1", 7);
    expect(await a.get("v1")).toBe(7);
    expect(await b.get("v1")).toBeNull();
    store.set("ms:https://a.example|v2", "not a number");
    expect(await a.get("v2")).toBeNull();
    await a.remove("v1");
    expect(await a.get("v1")).toBeNull();
  });
});

describe("background: the server returns an older copy (監査 T-10)", () => {
  it("an unlock that meets it fails with the warning and leaves the vault locked", async () => {
    mode = "rollback";
    const r = await ask({ op: "unlock", password: "master" });
    expect(r.ok).toBe(false);
    expect(r.error).toBe(ROLLBACK_TEXT);
    const st = (await ask({ op: "state" })).result as { unlocked: boolean; rollback?: string };
    expect(st.unlocked).toBe(false);
    expect(st.rollback).toBe(ROLLBACK_TEXT);
  });

  it("a sync while open locks the vault and the popup gets the warning, not the items", async () => {
    mode = "ok";
    expect((await ask({ op: "unlock", password: "master" })).ok).toBe(true);
    // a good unlock clears the warning
    expect(((await ask({ op: "state" })).result as { rollback?: string }).rollback).toBeUndefined();
    expect(JSON.stringify((await ask({ op: "page" })).result)).toContain("Shop");
    mode = "rollback";
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 60_000); // the page op syncs again
    const r = await ask({ op: "page" });
    vi.restoreAllMocks();
    expect(r.ok).toBe(false);
    expect(r.error).toBe(ROLLBACK_TEXT);
    expect(JSON.stringify(r)).not.toContain("Shop");
    const st = (await ask({ op: "state" })).result as { unlocked: boolean; rollback?: string };
    expect(st.unlocked).toBe(false);
    expect(st.rollback).toBe(ROLLBACK_TEXT);
    // nothing decrypted is reachable after the lock
    expect((await ask({ op: "search", query: "Shop" })).ok).toBe(false);
  });
});
