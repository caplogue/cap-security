// #5169: the icon's script is registered once and then left alone. The background starts again many times a day
// (and with the browser); taking the script out and putting it back each time left a moment without it, and the
// sign-in page that loaded in that moment got no icon and no fill (seen in test/quick-lock-ext-browser.mjs).
import { beforeEach, describe, expect, it, vi } from "vitest";

type Script = { id: string; js: string[]; matches: string[]; runAt: string; allFrames: boolean; world: string };
let registered: Script[] = [];
let calls: string[] = [];
let local: Record<string, unknown> = {};
let granted: string[] = [];

async function load() {
  vi.resetModules();
  (globalThis as { chrome?: unknown }).chrome = {
    storage: { local: { get: async () => ({ ...local }), set: async (v: object) => void Object.assign(local, v) } },
    permissions: { contains: async ({ origins }: { origins: string[] }) => origins.every((o) => granted.includes(o)) },
    scripting: {
      // the browser hands the patterns back in its own order
      getRegisteredContentScripts: async () => registered.map((s) => ({ ...s, matches: [...s.matches].sort(), persistAcrossSessions: true })),
      unregisterContentScripts: async ({ ids }: { ids: string[] }) => {
        calls.push("unregister");
        registered = registered.filter((s) => !ids.includes(s.id));
      },
      executeScript: async (o: { target: { tabId: number; allFrames?: boolean }; files: string[] }) => {
        calls.push(`inject ${o.target.tabId} ${o.files.join(",")} ${o.target.allFrames === true}`);
        return [];
      },
      registerContentScripts: async (s: Script[]) => {
        calls.push("register");
        registered.push(...s);
      },
    },
  };
  return import("../src/inline-setup.ts");
}

beforeEach(() => {
  registered = [];
  calls = [];
  local = {};
  granted = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
});

describe("syncInlineScript", () => {
  it("registers once; another start of the background with nothing changed touches nothing", async () => {
    expect(await (await load()).syncInlineScript()).toBe(true);
    expect(calls).toEqual(["register"]);
    calls = [];
    const again = await load();
    expect(await again.syncInlineScript()).toBe(true);
    expect(await again.syncInlineScript()).toBe(true);
    expect(calls).toEqual([]);
    expect(registered.length).toBe(1);
  });
  it("a changed grant replaces it, and both settings off take it out", async () => {
    const m = await load();
    await m.syncInlineScript();
    granted = ["https://*/*"];
    calls = [];
    expect(await m.syncInlineScript()).toBe(true);
    expect(calls).toEqual(["unregister", "register"]);
    expect(registered[0]!.matches).toEqual(["https://*/*"]);
    local = { inlineIcons: false, askSave: false };
    calls = [];
    expect(await m.syncInlineScript()).toBe(false);
    expect(calls).toEqual(["unregister"]);
    expect(registered).toEqual([]);
  });
  it("a registration of an older shape is replaced", async () => {
    const m = await load();
    await m.syncInlineScript();
    registered[0]!.runAt = "document_start";
    calls = [];
    await m.syncInlineScript();
    expect(calls).toEqual(["unregister", "register"]);
    expect(registered[0]!.runAt).toBe("document_idle");
  });
});

// #5169: even with the registration left alone, Chrome loaded the first page after its start without the script
// (no frame of it ever asked the background); the background puts it into the tabs that load right after the start
describe("injectInline", () => {
  it("puts inline.js into every frame of an https or granted loopback tab", async () => {
    const m = await load();
    expect(await m.injectInline(7, "https://example.test/login")).toBe(true);
    expect(await m.injectInline(8, "http://127.0.0.1:4321/")).toBe(true);
    expect(calls).toEqual(["inject 7 inline.js true", "inject 8 inline.js true"]);
  });
  it("leaves plain-http sites, other schemes, ungranted origins and a switched-off icon alone", async () => {
    const m = await load();
    expect(await m.injectInline(1, "http://example.test/")).toBe(false);
    expect(await m.injectInline(2, "chrome://newtab/")).toBe(false);
    expect(await m.injectInline(3, undefined)).toBe(false);
    granted = ["https://*/*"];
    expect(await m.injectInline(4, "http://localhost:8080/")).toBe(false);
    local = { inlineIcons: false, askSave: false };
    expect(await m.injectInline(5, "https://example.test/")).toBe(false);
    expect(calls).toEqual([]);
  });
  it("the patterns ignore the port and match the host exactly", async () => {
    const { inlinePatternCovers } = await load();
    expect(inlinePatternCovers(["http://localhost/*"], "http://localhost:9/x")).toBe(true);
    expect(inlinePatternCovers(["http://localhost/*"], "http://localhost.evil.test/")).toBe(false);
    expect(inlinePatternCovers(["https://*/*"], "not a url")).toBe(false);
  });
});
