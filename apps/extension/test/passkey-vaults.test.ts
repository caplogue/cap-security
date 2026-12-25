// #1669: a site's passkey can be saved to a shared vault this account may write to, and passkeys in
// shared vaults are offered at sign-in with the vault's name. Read-only vaults get nothing written.
import { beforeAll, describe, expect, it, vi } from "vitest";
const tick = async () => {
  for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 0));
};

const made = vi.hoisted(() => ({ items: [] as unknown[], order: [] as string[], puts: [] as { id: string; body: Record<string, unknown>; vault?: string }[] }));

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    personalVaultId = "v";
    constructor(_server: string) {}
    vaults() {
      return [
        { id: "v", kind: "personal", role: "owner" },
        { id: "shop", kind: "shared", role: "write" },
        { id: "family", kind: "shared", role: "owner" },
        { id: "ro", kind: "shared", role: "read" },
        { id: "em", kind: "emergency", role: "read" },
      ];
    }
    async login() {
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async sync() {
      return { items: made.items, cursors: { v: 1 } };
    }
    async putItem(id: string, _rev: number, body: Record<string, unknown>, vaultId?: string) {
      made.order.push(`put ${id}`);
      made.puts.push({ id, body, vault: vaultId });
      return 2;
    }
    lock() {}
    async logout() {}
  }
  return { ...real, CapClient: FakeClient };
});

import { saveTarget, vaultLabel, writableVaults } from "../src/passkey-vaults.ts";
import { parseEnvelope } from "../src/protocol.ts";

const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const EXT = "abcdefghijklmnopabcdefghijklmnop";
const BASE = `chrome-extension://${EXT}`;
const windows: string[] = [];
(globalThis as { chrome?: unknown }).chrome = {
  runtime: { id: EXT, getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({}) },
  storage: {
    local: { get: async () => ({ server: "https://vault.example.test", email: "a@example.test", passkeySites: ["example.com"] }), set: async () => {} },
    onChanged: event("storage"),
  },
  permissions: { contains: async () => true },
  tabs: { query: async () => [], create: async () => {}, update: async () => {} },
  action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
  windows: {
    onRemoved: event("windowRemoved"),
    create: async (w: { url: string }) => (windows.push(w.url), { id: 100 + windows.length }),
    remove: async () => {},
    update: async () => {},
  },
  alarms: { create: () => {}, clear: async () => true, onAlarm: event("alarm") },
  idle: { setDetectionInterval: () => {}, onStateChanged: event("idle") },
  commands: { onCommand: event("command") },
  scripting: { getRegisteredContentScripts: async () => [], unregisterContentScripts: async () => {}, registerContentScripts: async () => {} },
};

const challenge = "Q2hhbGxlbmdlQ2hhbGxlbmdlQ2hhbGxlbmdl";
const ui = { seq: 0, answers: new Map<number, { ok: boolean; result?: unknown; error?: string }>(), on: (_m: unknown) => {} };
async function call(req: Record<string, unknown>) {
  const s = ++ui.seq;
  void ui.on({ seq: s, req });
  for (let i = 0; i < 50 && !ui.answers.has(s); i++) await tick();
  return ui.answers.get(s)!;
}

function pagePort() {
  const got: Record<string, unknown>[] = [];
  let on: (m: unknown) => void = () => {};
  const port = {
    name: "",
    sender: { id: EXT, tab: { id: 7, windowId: 1, url: "https://example.com/signin" }, frameId: 0, url: "https://example.com/signin" },
    postMessage: (m: Record<string, unknown>) => void got.push(m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (m: unknown) => void) => (on = cb) },
    onDisconnect: { addListener: () => {} },
  };
  return { port, got, send: (m: unknown) => on(m) };
}

let connectPage: () => ReturnType<typeof pagePort>;

beforeAll(async () => {
  const { createPasskey } = await import("@cap/core");
  const mk = async (rpId: string, user: string) =>
    (await createPasskey({ origin: `https://${rpId}`, rpId, challenge, userHandle: "dXNlcg", userName: user, userDisplayName: user, algs: [-7] })).stored;
  made.items = [
    { vault_id: "v", id: "mine", revision: 1, deleted: false, updated_at: 1, body: { title: "Mine", passkey: await mk("example.com", "me@example.com") } },
    { vault_id: "shop", id: "shared", revision: 1, deleted: false, updated_at: 1, body: { title: "Shop admin", passkey: await mk("example.com", "shop@example.com") } },
    { vault_id: "ro", id: "readonly", revision: 1, deleted: false, updated_at: 1, body: { title: "Read only", passkey: await mk("example.com", "ro@example.com") } },
    { vault_id: "ro", id: "old", revision: 1, deleted: false, updated_at: 1, body: { title: "Old RO", passkey: (({ prfSecret: _x, ...pk }) => pk)(await mk("example.com", "old@example.com")) } },
  ];

  await import("../src/background.ts");
  const { PASSKEY_PORT, UI_PORT } = await import("../src/protocol.ts");
  const uiPort = {
    name: UI_PORT,
    sender: { id: EXT, url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
    postMessage: (m: { seq: number; ok: boolean }) => void ui.answers.set(m.seq, m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (m: unknown) => void) => (ui.on = cb) },
    onDisconnect: { addListener: () => {} },
  };
  for (const cb of listeners.get("connect")!) cb(uiPort);
  connectPage = () => {
    const p = pagePort();
    p.port.name = PASSKEY_PORT;
    for (const cb of listeners.get("connect")!) cb(p.port);
    return p;
  };
});


const create = { kind: "create", challenge, rpId: "example.com", rpName: "Example", userId: "bmV3", userName: "new@example.com", userDisplayName: "New", algs: [-7], exclude: [] };

async function openWindow(seq: number, req: Record<string, unknown>) {
  const before = windows.length;
  const p = connectPage();
  p.send({ seq, req });
  await tick();
  expect(windows.length).toBe(before + 1);
  return { p, id: new URL(windows.at(-1)!).hash.slice(1) };
}

describe("which vault a site's passkey goes to and comes from (#1669)", () => {
  it("pure rules: personal first, then writable shared vaults; read-only and emergency vaults never", () => {
    const vs = [
      { id: "ro", kind: "shared", role: "read" },
      { id: "shop", kind: "shared", role: "write" },
      { id: "v", kind: "personal", role: "owner" },
      { id: "em", kind: "emergency", role: "write" },
    ] as const;
    expect(writableVaults([...vs]).map((v) => v.id)).toEqual(["v", "shop"]);
    expect(saveTarget([...vs])).toBe("v");
    expect(saveTarget([...vs], "shop")).toBe("shop");
    expect(saveTarget([...vs], "ro")).toBeNull();
    expect(saveTarget([...vs], "em")).toBeNull();
    expect(saveTarget([...vs], "nope")).toBeNull();
    expect(vaultLabel(vs[2])).toBe("Personal vault");
    expect(vaultLabel(vs[1])).toBe("Shared vault shop");
    expect(parseEnvelope({ seq: 1, req: { op: "pkDecide", id: "abc", decision: "approve", vault: "shop" } })?.req).toMatchObject({ vault: "shop" });
    expect(parseEnvelope({ seq: 1, req: { op: "pkDecide", id: "abc", decision: "approve", vault: "../x" } })).toBeNull();
  });

  it("create: the window lists only the vaults this account may write to, personal first", async () => {
    expect((await call({ op: "unlock", password: "master" })).ok).toBe(true);
    const { id } = await openWindow(1, create);
    const info = (await call({ op: "pkPending", id })).result as { vaults: { id: string; label: string }[] };
    expect(info.vaults).toEqual([
      { id: "v", label: "Personal vault" },
      { id: "shop", label: "Shared vault shop" },
      { id: "family", label: "Shared vault family" },
    ]);
    await call({ op: "pkDecide", id, decision: "deny" });
  });

  it("create: saved to the shared vault chosen in the window", async () => {
    const { p, id } = await openWindow(2, create);
    made.puts.length = 0;
    expect((await call({ op: "pkDecide", id, decision: "approve", vault: "shop" })).ok).toBe(true);
    await tick();
    expect(made.puts).toHaveLength(1);
    expect(made.puts[0]!.vault).toBe("shop");
    expect(p.got.at(-1)).toMatchObject({ seq: 2, ok: true });
  });

  it("create: nothing named = the personal vault", async () => {
    const { id } = await openWindow(3, create);
    made.puts.length = 0;
    expect((await call({ op: "pkDecide", id, decision: "approve" })).ok).toBe(true);
    expect(made.puts[0]!.vault).toBe("v");
  });

  it("create: a read-only (or emergency) vault is refused and nothing is written", async () => {
    for (const [seq, vault] of [[4, "ro"], [5, "em"]] as const) {
      const { p, id } = await openWindow(seq, create);
      made.puts.length = 0;
      const r = await call({ op: "pkDecide", id, decision: "approve", vault });
      expect(r.ok).toBe(false);
      expect(made.puts).toHaveLength(0);
      expect(p.got.some((m) => m.ok === true)).toBe(false);
      await call({ op: "pkDecide", id, decision: "deny" });
    }
  });

  it("get: passkeys in shared vaults (read-only too) are offered, each with its vault's name", async () => {
    const { id } = await openWindow(6, { kind: "get", challenge, rpId: "example.com", allow: [] });
    const info = (await call({ op: "pkPending", id })).result as { candidates: { id: string; vault: string }[] };
    const byId = Object.fromEntries(info.candidates.map((c) => [c.id, c.vault]));
    expect(byId["v/mine"]).toBe("Personal vault");
    expect(byId["shop/shared"]).toBe("Shared vault shop");
    expect(byId["ro/readonly"]).toBe("Shared vault ro");
    await call({ op: "pkDecide", id, decision: "deny" });
  });

  it("get from a read-only vault signs in, but writes no last-used mark", async () => {
    const { p, id } = await openWindow(7, { kind: "get", challenge, rpId: "example.com", allow: [] });
    made.puts.length = 0;
    expect((await call({ op: "pkDecide", id, decision: "approve", item: "ro/readonly" })).ok).toBe(true);
    await tick();
    expect(p.got.at(-1)).toMatchObject({ seq: 7, ok: true });
    expect(made.puts).toHaveLength(0);
  });

  it("get from a writable shared vault writes the last-used mark there", async () => {
    const { id } = await openWindow(8, { kind: "get", challenge, rpId: "example.com", allow: [] });
    made.puts.length = 0;
    expect((await call({ op: "pkDecide", id, decision: "approve", item: "shop/shared" })).ok).toBe(true);
    await tick();
    expect(made.puts.map((x) => [x.id, x.vault])).toEqual([["shared", "shop"]]);
  });

  it("PRF needing a new secret on a read-only vault: refused (NotAllowedError), nothing written", async () => {
    const { p, id } = await openWindow(9, { kind: "get", challenge, rpId: "example.com", allow: [], ext: { prf: { eval: { first: "c2FsdA" } } } });
    made.puts.length = 0;
    expect((await call({ op: "pkDecide", id, decision: "approve", item: "ro/old" })).ok).toBe(true);
    await tick();
    expect(p.got.at(-1)).toMatchObject({ seq: 9, ok: false, error: "NotAllowedError" });
    expect(made.puts).toHaveLength(0);
  });

  it("Signal API marks are written only in vaults this account may write to", async () => {
    const p = connectPage();
    made.puts.length = 0;
    // every example.com passkey in the vault is absent from the accepted list -> all would be marked
    p.send({ seq: 10, req: { kind: "signal", op: "accepted", rpId: "example.com", userId: "dXNlcg", ids: [] } });
    for (let i = 0; i < 6; i++) await tick();
    expect(p.got).toContainEqual({ seq: 10, ok: true });
    const vaults = new Set(made.puts.map((x) => x.vault));
    expect(vaults.has("ro")).toBe(false);
    expect([...vaults].sort()).toEqual(["shop", "v"]);
  });
});
