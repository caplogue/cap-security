// #1666: a conditional (autofill) passkey request. Opening the page opens no window; the
// background only tells the page whether to show the suggestion under its username field
// (passkeys for this rpId only). Picking it opens the approval window, and approving signs.
import { beforeAll, describe, expect, it, vi } from "vitest";

const tick = async () => {
  for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 0));
};

const made = vi.hoisted(() => ({ items: [] as unknown[], order: [] as string[], puts: [] as { id: string; body: Record<string, unknown> }[] }));

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    token: string | null = null;
    personalVaultId = "v";
    constructor(_server: string) {}
    vaults() {
      return [{ id: "v", kind: "personal", role: "owner" }];
    }
    async login() {
      this.token = "t";
    }
    async unlock() {}
    async rotateDue() {}
    async sync() {
      return { items: made.items, cursors: { v: 1 } };
    }
    async putItem(id: string, _rev: number, body: Record<string, unknown>) {
      made.order.push(`put ${id}`);
      made.puts.push({ id, body });
      return 2;
    }
    lock() {}
    async logout() {}
  }
  return { ...real, CapClient: FakeClient };
});

import { conditionalOffer, matchPasskeys, offerLabel, wantsWebauthn } from "../src/passkey-offer.ts";
import { parsePasskeyControl, parsePasskeyMessage } from "../src/protocol.ts";

const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const EXT = "abcdefghijklmnopabcdefghijklmnop";
const BASE = `chrome-extension://${EXT}`;
const windows: string[] = [];
(globalThis as { chrome?: unknown }).chrome = {
  runtime: { id: EXT, getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({}) },
  storage: {
    local: { get: async () => ({ server: "https://vault.example.test", email: "a@example.test", passkeySites: ["login.example.com"] }), set: async () => {} },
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
    sender: { id: EXT, tab: { id: 7, windowId: 1, url: "https://login.example.com/signin" }, frameId: 0, url: "https://login.example.com/signin" },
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
    { vault_id: "v", id: "mine", revision: 1, deleted: false, updated_at: 1, body: { title: "Example", passkey: await mk("example.com", "me@example.com") } },
    { vault_id: "v", id: "elsewhere", revision: 1, deleted: false, updated_at: 1, body: { title: "Other", passkey: await mk("other.example.net", "me@other") } },
    // #1667: a passkey saved before PRF (no prfSecret)
    { vault_id: "v", id: "old", revision: 1, deleted: false, updated_at: 1, body: { title: "Login", passkey: (({ prfSecret: _x, ...pk }) => pk)(await mk("login.example.com", "old@example.com")) } },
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

const get = (seq: number, rpId = "example.com") => ({ seq, req: { kind: "get", conditional: true, challenge, rpId, allow: [] } });

describe("conditional passkey requests (#1666)", () => {
  it("the port takes the conditional flag and the pick / cancel messages, nothing else", () => {
    expect(parsePasskeyMessage(get(1))?.req).toMatchObject({ kind: "get", conditional: true });
    expect(parsePasskeyMessage({ seq: 1, req: { kind: "get", challenge, allow: [], conditional: "yes" } })).toBeNull();
    expect(parsePasskeyControl({ seq: 3, pick: true })).toEqual({ seq: 3, op: "pick" });
    expect(parsePasskeyControl({ seq: 3, cancel: true })).toEqual({ seq: 3, op: "cancel" });
    expect(parsePasskeyControl({ seq: 3, pick: true, item: "x" })).toBeNull();
    expect(parsePasskeyControl({ seq: 3, pick: 1 })).toBeNull();
  });

  it("only passkeys of the request's rpId (and allow-list) are offered", () => {
    const pk = (rpId: string, credentialId: string) => ({ credentialId, rpId, userHandle: "h", userName: "u", userDisplayName: "u", privateKey: "k", alg: -7 as const, created_at: 1 });
    const all = [{ it: 1, pk: pk("example.com", "a") }, { it: 2, pk: pk("other.example.net", "b") }, { it: 3, pk: null }, { it: 4, pk: pk("example.com", "c") }];
    expect(matchPasskeys(all, "example.com", []).map((x) => x.it)).toEqual([1, 4]);
    expect(matchPasskeys(all, "example.com", ["c"]).map((x) => x.it)).toEqual([4]);
    expect(matchPasskeys(all, "nothing.example", [])).toEqual([]);
    expect(conditionalOffer(true, 0)).toBeNull();
    expect(conditionalOffer(false, 0)).toEqual({ locked: true, count: 0 });
    expect(offerLabel({ locked: false, count: 1 }, "ja-JP")).toBe("パスキーでログイン（CAP SECURITY）");
    expect(offerLabel({ locked: true, count: 0 }, "ja")).toBe("CAP SECURITY を開いてパスキーを使う");
    expect(offerLabel({ locked: false, count: 1 }, "en-US")).toBe("Sign in with a passkey (CAP SECURITY)");
    expect(wantsWebauthn("username webauthn")).toBe(true);
    expect(wantsWebauthn("WebAuthn")).toBe(true);
    expect(wantsWebauthn("username")).toBe(false);
  });

  it("while locked: the page gets the 'open CAP SECURITY' offer and no window opens", async () => {
    const p = connectPage();
    p.send(get(1));
    await tick();
    expect(p.got).toEqual([{ seq: 1, offer: { locked: true, count: 0 } }]);
    expect(windows).toEqual([]);
    p.send({ seq: 1, cancel: true });
    await tick();
    expect(p.got.at(-1)).toMatchObject({ seq: 1, ok: false, error: "AbortError" });
  });

  it("unlocked: opening the page opens no window; picking opens it, and approving returns the signature", async () => {
    expect((await call({ op: "unlock", password: "master" })).ok).toBe(true);
    const p = connectPage();
    p.send(get(1));
    await tick();
    expect(p.got).toEqual([{ seq: 1, offer: { locked: false, count: 1 } }]);
    expect(windows).toEqual([]); // 1. nothing pops up on page load

    p.send({ seq: 1, pick: true });
    p.send({ seq: 1, pick: true }); // a double click opens one window
    await tick();
    expect(windows).toHaveLength(1);
    const id = new URL(windows[0]!).hash.slice(1);
    const info = (await call({ op: "pkPending", id })).result as { candidates: { id: string }[]; rpId: string };
    expect(info.rpId).toBe("example.com");
    expect(info.candidates.map((c) => c.id)).toEqual(["v/mine"]); // 4. the other site's passkey is not offered
    expect((await call({ op: "pkDecide", id, decision: "approve", item: "v/mine" })).ok).toBe(true);
    await tick();
    const done = p.got.at(-1) as { seq: number; ok: boolean; result: { id: string; response: { signature: string } } };
    expect(done.seq).toBe(1);
    expect(done.ok).toBe(true);
    expect(done.result.response.signature.length).toBeGreaterThan(20);
  });

  it("a site with no passkey in the vault gets no offer (the browser's own autofill keeps it)", async () => {
    const p = connectPage();
    p.send({ seq: 1, req: { kind: "get", conditional: true, challenge, rpId: "example.com", allow: ["bm9uZQ"] } });
    await tick();
    expect(p.got).toEqual([{ seq: 1, ok: false, fallback: true }]);
  });

  it("a page cannot get another site's passkeys offered by naming its rpId", async () => {
    const p = connectPage();
    p.send(get(1, "other.example.net"));
    await tick();
    expect(p.got).toEqual([{ seq: 1, ok: false, error: "SecurityError" }]);
    expect(windows).toHaveLength(1);
  });

  it("a new conditional request from the page replaces the old one", async () => {
    const p = connectPage();
    p.send(get(1));
    p.send(get(2));
    await tick();
    expect(p.got).toContainEqual({ seq: 1, ok: false, error: "AbortError" });
    expect(p.got).toContainEqual({ seq: 2, offer: { locked: false, count: 1 } });
    p.send({ seq: 2, cancel: true });
  });
});

describe("WebAuthn extensions through the port and the background (#1667)", () => {
  it("the port takes credProps / prf / largeBlob in fixed shapes and drops anything else", () => {
    const c = { kind: "create", challenge, rpName: "E", userId: "dXNlcg", userName: "u", userDisplayName: "u", algs: [-7], exclude: [] };
    expect(parsePasskeyMessage({ seq: 1, req: { ...c, ext: { credProps: true, prf: { eval: { first: "AQ" } }, largeBlob: { support: "required" } } } })?.req).toMatchObject({
      ext: { credProps: true, prf: { eval: { first: "AQ" } }, largeBlob: { support: "required" } },
    });
    expect(parsePasskeyMessage({ seq: 1, req: { ...c, ext: { prf: {} } } })?.req).toMatchObject({ ext: { prf: {} } });
    expect(parsePasskeyMessage({ seq: 1, req: { ...c, ext: { hmacCreateSecret: true } } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...c, ext: { largeBlob: { support: "maybe" } } } })).toBeNull();
    const g = { kind: "get", challenge, allow: [] };
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { prf: { eval: { first: "AQ", second: "Ag" }, evalByCredential: { Y3JlZA: { first: "Aw" } } } } } })?.req).toMatchObject({
      ext: { prf: { eval: { first: "AQ", second: "Ag" }, evalByCredential: { Y3JlZA: { first: "Aw" } } } },
    });
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { largeBlob: { read: true } } } })?.req).toMatchObject({ ext: { largeBlob: { read: true } } });
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { largeBlob: { read: true, write: "AQ" } } } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { largeBlob: { write: "A".repeat(2732) } } } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { prf: { eval: { first: "not base64!" } } } } })).toBeNull();
    const many = Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, { first: "AQ" }]));
    expect(parsePasskeyMessage({ seq: 1, req: { ...g, ext: { prf: { evalByCredential: many } } } })).toBeNull();
  });

  it("PRF on an older passkey: its new secret is saved before the site gets the value, and the value repeats", async () => {
    const signIn = async (seq: number) => {
      const before = windows.length;
      const p = connectPage();
      p.send({ seq, req: { kind: "get", challenge, rpId: "login.example.com", allow: [], ext: { prf: { eval: { first: "c2FsdA" } } } } });
      await tick();
      expect(windows.length).toBe(before + 1);
      const id = new URL(windows.at(-1)!).hash.slice(1);
      made.order.length = 0;
      const answered = new Promise<void>((res) => {
        const push = p.port.postMessage;
        p.port.postMessage = (m) => {
          made.order.push("answer");
          push(m);
          res();
          return undefined;
        };
      });
      expect((await call({ op: "pkDecide", id, decision: "approve", item: "v/old" })).ok).toBe(true);
      await answered;
      await tick();
      return { got: p.got.at(-1) as { ok: boolean; result: { clientExtensionResults: { prf: { results: { first: string } } } } }, order: [...made.order] };
    };
    const one = await signIn(11);
    expect(one.got.ok).toBe(true);
    expect(one.order).toEqual(["put old", "answer"]); // saved first
    const saved = made.puts.at(-1)!.body.passkey as { prfSecret?: string; last_used_at?: number };
    expect(saved.prfSecret).toBeTruthy();
    expect(saved.last_used_at).toBeGreaterThan(0);
    const two = await signIn(12);
    expect(two.order[0]).toBe("answer"); // the secret exists now: nothing to save before answering
    expect(two.got.result.clientExtensionResults.prf.results.first).toBe(one.got.result.clientExtensionResults.prf.results.first);
  });
});

describe("Signal API from the page (#1668)", () => {
  type Pk = { credentialId: string; userHandle: string; userName: string; userDisplayName: string; privateKey: string; unknown_at?: number };
  const pkOf = (id: string) => ((made.items as { id: string; body: { passkey: Pk } }[]).find((x) => x.id === id)!.body.passkey);
  const send = async (req: Record<string, unknown>) => {
    const p = connectPage();
    const before = made.puts.length;
    p.send({ seq: 31, req: { kind: "signal", ...req } });
    for (let i = 0; i < 20 && !p.got.length; i++) await tick();
    return { reply: p.got[0], puts: made.puts.slice(before) };
  };

  it("parses only the three shapes", async () => {
    const { parsePasskeySignal } = await import("../src/protocol.ts");
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "unknown", rpId: "example.com", credentialId: "Y3JlZA" } })?.signal).toEqual({ kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" });
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "accepted", rpId: "example.com", userId: "dXNlcg", ids: ["Y3JlZA"] } })?.signal).toMatchObject({ kind: "accepted", userHandle: "dXNlcg" });
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "user", rpId: "example.com", userId: "dXNlcg", name: "n", displayName: "d" } })?.signal).toMatchObject({ kind: "user", name: "n" });
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "delete", rpId: "example.com", credentialId: "Y3JlZA" } })).toBeNull();
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "unknown", credentialId: "Y3JlZA" } })).toBeNull(); // no rpId
    expect(parsePasskeySignal({ seq: 1, req: { kind: "signal", op: "unknown", rpId: "example.com", credentialId: "Y3JlZA", privateKey: "x" } })).toBeNull();
  });

  it("signalUnknownCredential marks that passkey (not deleted); signalAllAcceptedCredentials listing it clears the mark", async () => {
    const cred = pkOf("mine").credentialId;
    const a = await send({ op: "unknown", rpId: "example.com", credentialId: cred });
    expect(a.reply).toEqual({ seq: 31, ok: true });
    expect(a.puts.map((x) => x.id)).toEqual(["mine"]);
    const saved = a.puts[0]!.body.passkey as Pk;
    expect(saved.unknown_at).toBeGreaterThan(0);
    expect(saved.privateKey).toBe(pkOf("mine").privateKey); // 3. kept, only marked
    const b = await send({ op: "accepted", rpId: "example.com", userId: pkOf("mine").userHandle, ids: [cred] });
    expect(b.puts.map((x) => x.id)).toEqual(["mine"]);
    expect((b.puts[0]!.body.passkey as Pk).unknown_at).toBeUndefined();
    const c = await send({ op: "accepted", rpId: "example.com", userId: pkOf("mine").userHandle, ids: ["b3RoZXI"] });
    expect((c.puts[0]!.body.passkey as Pk).unknown_at).toBeGreaterThan(0);
    expect(c.puts[0]!.body.passkey).toHaveProperty("privateKey");
  });

  it("signalCurrentUserDetails renames the passkey's user", async () => {
    const r = await send({ op: "user", rpId: "example.com", userId: pkOf("mine").userHandle, name: "new@example.com", displayName: "New Name" });
    expect(r.puts.map((x) => x.id)).toEqual(["mine"]);
    expect(r.puts[0]!.body.passkey).toMatchObject({ userName: "new@example.com", userDisplayName: "New Name" });
    expect(r.puts[0]!.body.title).toBe("Example");
  });

  it("a signal naming another site's rpId is dropped (nothing written), and the page learns nothing", async () => {
    const other = pkOf("elsewhere");
    const r = await send({ op: "unknown", rpId: "other.example.net", credentialId: other.credentialId });
    expect(r.puts).toEqual([]);
    expect(r.reply).toEqual({ seq: 31, ok: true });
    const u = await send({ op: "user", rpId: "other.example.net", userId: other.userHandle, name: "x", displayName: "x" });
    expect(u.puts).toEqual([]);
  });
});
