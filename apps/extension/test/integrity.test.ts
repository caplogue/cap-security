// 監査 T-13: the extension compares the vault page's code with signed releases.
// A fake instance serves index.html and app.js; a fake GitHub serves the
// releases' build.json. Different JS → the badge turns red and the popup is told;
// the same JS → nothing.
import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { CODE_CHECKING, CODE_WARNING, RELEASE_ORIGINS, checkVaultCode, knownFrom, parseList, releaseLists } from "../src/integrity.ts";

const hex = (s: string) => createHash("sha256").update(s).digest("hex");
const INSTANCE = "https://vault.example.test";
const REPO = "caplogue/cap-security";
const RELEASED = { html: "<!doctype html><title>vault</title>", js: "console.log('released vault')" };
const list = (html: string, js: string) => ({ "index.html": hex(html), "app.js": hex(js), "app.css": "c".repeat(64) });

/** what the instance serves now */
const served = { html: RELEASED.html, js: RELEASED.js };
let githubAllowed = true;
const calls: string[] = [];
async function fakeFetch(url: string): Promise<Response> {
  calls.push(url);
  const json = (o: unknown) => new Response(JSON.stringify(o), { status: 200, headers: { "content-type": "application/json" } });
  if (url === `${INSTANCE}/`) return new Response(served.html);
  if (url === `${INSTANCE}/app.js`) return new Response(served.js);
  if (url.startsWith(`https://api.github.com/repos/${REPO}/releases`))
    return json([
      { tag_name: "v0.0.2", draft: true, assets: [{ name: "build.json", browser_download_url: `https://github.com/${REPO}/releases/download/v0.0.2/build.json` }] },
      {
        tag_name: "v0.0.1",
        assets: [
          { name: "build-hosted.json", browser_download_url: `https://github.com/${REPO}/releases/download/v0.0.1/build-hosted.json` },
          { name: "build.json", browser_download_url: `https://elsewhere.example/build.json` },
        ],
      },
    ]);
  if (url === `https://github.com/${REPO}/releases/download/v0.0.1/build-hosted.json`) return json(list(RELEASED.html, RELEASED.js));
  if (url.includes("v0.0.2")) return json(list("draft", "draft"));
  return new Response("not found", { status: 404 });
}

describe("integrity.ts", () => {
  it("reads only the published releases' lists from the repository", async () => {
    const lists = await releaseLists((u) => fakeFetch(u), REPO);
    expect(lists).toEqual([list(RELEASED.html, RELEASED.js)]);
    expect(calls.some((c) => c.includes("elsewhere"))).toBe(false);
    expect(calls.some((c) => c.includes("v0.0.2"))).toBe(false);
  });

  it("match, differs, unknown", async () => {
    const known = knownFrom([list(RELEASED.html, RELEASED.js)]);
    expect(await checkVaultCode((u) => fakeFetch(u), INSTANCE, known)).toEqual({ state: "match" });
    served.js = RELEASED.js + " ";
    expect(await checkVaultCode((u) => fakeFetch(u), INSTANCE, known)).toEqual({ state: "differs", files: ["app.js"] });
    served.js = RELEASED.js;
    served.html = "<!doctype html><script src=evil.js></script>";
    expect(await checkVaultCode((u) => fakeFetch(u), INSTANCE, known)).toEqual({ state: "differs", files: ["index.html"] });
    served.html = RELEASED.html;
    expect((await checkVaultCode((u) => fakeFetch(u), INSTANCE, knownFrom([]))).state).toBe("unknown");
    expect((await checkVaultCode(async () => Promise.reject(new TypeError("offline")), INSTANCE, known)).state).toBe("unknown");
  });

  it("the lists signed after each hosted deploy (prereleases vX-hosted.N): the page of any of the last ones matches, one byte off does not", async () => {
    // release.yml signs build-hosted.json after every deploy (apps/web/scripts/hosted-list.mjs) as a prerelease
    const deploys = ["a", "b", "c"].map((n) => ({ html: `<!doctype html><title>vault ${n}</title>`, js: `console.log('deploy ${n}')` }));
    const rel = deploys.map((d, i) => ({ tag_name: `v0.40.0-hosted.2026122500000${i}`, prerelease: true, assets: [{ name: "build-hosted.json", browser_download_url: `https://github.com/${REPO}/releases/download/v0.40.0-hosted.${i}/build-hosted.json` }] }));
    let page = deploys[1]!;
    const f = async (url: string): Promise<Response> => {
      const json = (o: unknown) => new Response(JSON.stringify(o), { status: 200 });
      if (url.startsWith(`https://api.github.com/repos/${REPO}/releases`)) return json(rel.reverse());
      const i = rel.findIndex((r) => r.assets[0]!.browser_download_url === url);
      if (i >= 0) return json(list(deploys[Number(rel[i]!.tag_name.slice(-1))]!.html, deploys[Number(rel[i]!.tag_name.slice(-1))]!.js));
      if (url === `${INSTANCE}/`) return new Response(page.html);
      if (url === `${INSTANCE}/app.js`) return new Response(page.js);
      return new Response("not found", { status: 404 });
    };
    const known = knownFrom(await releaseLists(f, REPO));
    expect(known.lists).toBe(3);
    expect(await checkVaultCode(f, INSTANCE, known)).toEqual({ state: "match" });
    page = { html: deploys[1]!.html, js: deploys[1]!.js.replace("d", "e") };
    expect(page.js.length).toBe(deploys[1]!.js.length);
    expect(await checkVaultCode(f, INSTANCE, known)).toEqual({ state: "differs", files: ["app.js"] });
  });

  it("parseList refuses what is not a release list", () => {
    expect(parseList({ "index.html": "x", "app.js": "y" })).toBeNull();
    expect(parseList({ "app.js": "a".repeat(64) })).toBeNull();
    expect(parseList([])).toBeNull();
    expect(parseList({ "index.html": "a".repeat(64), "app.js": "b".repeat(64), "../x": "c".repeat(64) })).toBeNull();
  });
});

// ---------- the background, with a fake browser ----------
const badge: { text?: string; color?: string; title?: string } = {};
const listeners = new Map<string, Array<(...a: unknown[]) => unknown>>();
const event = (name: string) => ({ addListener: (cb: (...a: unknown[]) => unknown) => listeners.set(name, [...(listeners.get(name) ?? []), cb]) });
const BASE = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
(globalThis as { chrome?: unknown }).chrome = {
  runtime: { id: "abcdefghijklmnopabcdefghijklmnop", getURL: (p: string) => `${BASE}/${p}`, onConnect: event("connect"), getPlatformInfo: async () => ({}) },
  storage: { local: { get: async () => ({ server: INSTANCE, email: "a@example.test" }), set: async () => {}, remove: async () => {} }, onChanged: event("storage") },
  permissions: { contains: async (p: { origins: string[] }) => githubAllowed && p.origins.every((o) => RELEASE_ORIGINS.includes(o)) },
  tabs: { query: async () => [], onUpdated: event("tabUpdated") },
  windows: { onRemoved: event("windowRemoved") },
  alarms: { create: () => {}, clear: async () => true, onAlarm: event("alarm") },
  idle: { setDetectionInterval: () => {}, onStateChanged: event("idle") },
  commands: { onCommand: event("command") },
  action: {
    setBadgeText: async (d: { text: string }) => void (badge.text = d.text),
    setBadgeBackgroundColor: async (d: { color: string }) => void (badge.color = d.color),
    setTitle: async (d: { title: string }) => void (badge.title = d.title),
  },
  scripting: { getRegisteredContentScripts: async () => [], unregisterContentScripts: async () => {}, registerContentScripts: async () => {} },
};

let onMessage: (msg: unknown) => unknown;
const answers = new Map<number, { ok: boolean; result?: unknown }>();
let seq = 0;
const tick = async () => {
  for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 0));
};
async function state() {
  const s = ++seq;
  void onMessage({ seq: s, req: { op: "state" } });
  for (let i = 0; i < 50 && !answers.has(s); i++) await tick();
  return answers.get(s)!.result as { code?: string };
}
/** the vault's tab finished loading */
async function openVaultTab() {
  for (const cb of listeners.get("tabUpdated") ?? []) cb(1, { status: "complete" }, { id: 1, url: `${INSTANCE}/#/`, windowId: 1 });
  await tick();
}

beforeAll(async () => {
  vi.stubGlobal("fetch", (u: string) => fakeFetch(String(u)));
  await import("../src/background.ts");
  const { UI_PORT } = await import("../src/protocol.ts");
  const port = {
    name: UI_PORT,
    sender: { id: "abcdefghijklmnopabcdefghijklmnop", url: `${BASE}/popup.html`, origin: BASE, frameId: 0 },
    postMessage: (m: { seq: number; ok: boolean; result?: unknown }) => answers.set(m.seq, m),
    disconnect: () => {},
    onMessage: { addListener: (cb: (msg: unknown) => unknown) => (onMessage = cb) },
    onDisconnect: { addListener: () => {} },
  };
  for (const cb of listeners.get("connect")!) cb(port);
});

describe("background: opening the vault's tab checks its code (監査 T-13)", () => {
  it("the same code as a signed release: no badge, no warning", async () => {
    served.html = RELEASED.html;
    served.js = RELEASED.js;
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now);
    await openVaultTab();
    expect(calls).toContain(`${INSTANCE}/app.js`);
    expect(badge.text).toBe("");
    expect((await state()).code).toBeUndefined();
    vi.restoreAllMocks();
  });

  it("a server that serves a different app.js: grey first, red when it still differs 30 minutes later (#3395)", async () => {
    served.js = RELEASED.js.replace("released", "patched!");
    const now = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(now + 120_000); // past the once-a-minute limit
    await openVaultTab();
    vi.restoreAllMocks();
    expect(badge.text).toBe("…");
    expect((await state()).code).toBeUndefined();
    expect((await state() as { codeChecking?: string }).codeChecking).toBe(CODE_CHECKING);
    // the re-check (the alarm) 31 minutes on: still different → red
    vi.spyOn(Date, "now").mockReturnValue(now + 120_000 + 31 * 60_000);
    for (const cb of listeners.get("alarm") ?? []) cb({ name: "codecheck" });
    await tick();
    vi.restoreAllMocks();
    expect(badge.text).toBe("!");
    expect(badge.color).toBe("#b00012");
    expect(badge.title).toContain(CODE_WARNING);
    expect((await state()).code).toBe(CODE_WARNING);
  });

  it("back to the released code: the warning goes away", async () => {
    served.js = RELEASED.js;
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 40 * 60_000); // past the red test's re-check
    await openVaultTab();
    vi.restoreAllMocks();
    expect(badge.text).toBe("");
    expect((await state()).code).toBeUndefined();
  });

  it("another site's tab is not checked", async () => {
    const before = calls.length;
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 360_000);
    for (const cb of listeners.get("tabUpdated") ?? []) cb(2, { status: "complete" }, { id: 2, url: "https://shop.example.com/", windowId: 1 });
    await tick();
    vi.restoreAllMocks();
    expect(calls.length).toBe(before);
  });
});
