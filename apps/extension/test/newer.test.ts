// #3367: the extension learns once a day whether its store has a newer version (src/newer.ts).
import { describe, expect, it } from "vitest";
import { NEWER_EVERY_MS, NEWER_KEY, NEWER_RETRY_MS, compareVersions, latestFor, lookForNewer, newerSeen, storeOf } from "../src/newer.ts";

const INSTANCE = "https://vault.example.test";
const health = (extension: unknown) => ({ ok: true, latest: { android: "0.38.0", ios: "", desktop: "", extension } });
const memory = () => {
  const m: Record<string, unknown> = {};
  return { m, get: async (keys: string[]) => Object.fromEntries(keys.filter((k) => k in m).map((k) => [k, m[k]])), set: async (o: Record<string, unknown>) => void Object.assign(m, o) };
};
const server = (body: unknown, status = 200) => {
  const calls: { url: string; init: RequestInit }[] = [];
  return { calls, fetch: async (url: string, init: RequestInit) => (calls.push({ url, init }), new Response(typeof body === "string" ? body : JSON.stringify(body), { status })) };
};

describe("storeOf", () => {
  it("tells the store from the extension's address and its update_url", () => {
    expect(storeOf("chrome-extension://abc/")).toBe("chrome");
    expect(storeOf("chrome-extension://abc/", "https://clients2.google.com/service/update2/crx")).toBe("chrome");
    expect(storeOf("chrome-extension://abc/", "https://edge.microsoft.com/extensionwebstorebase/v1/crx")).toBe("edge");
    expect(storeOf("moz-extension://uuid/")).toBe("firefox");
    expect(storeOf("safari-web-extension://uuid/")).toBe("safari");
  });
});

describe("latestFor", () => {
  it("reads the store's version, and nothing from anything malformed", () => {
    expect(latestFor(health({ chrome: "0.11.0", firefox: "", edge: "", safari: "" }), "chrome")).toBe("0.11.0");
    expect(latestFor(health({ chrome: "0.11.0", firefox: "" }), "firefox")).toBe("");
    for (const h of [null, "x", {}, { latest: null }, { latest: { extension: "0.11.0" } }, health({ chrome: 11 }), health({ chrome: "<b>1</b>" }), health({ chrome: "1.2.3.4.5" })]) expect(latestFor(h, "chrome"), JSON.stringify(h)).toBe("");
  });
  it("compares versions by number", () => {
    expect(compareVersions("0.10.3", "0.11.0")).toBe(-1);
    expect(compareVersions("0.11.0", "0.11")).toBe(0);
    expect(compareVersions("0.9.9", "0.10.0")).toBe(-1);
    expect(compareVersions("1.0.0", "0.99.99")).toBe(1);
  });
});

describe("lookForNewer / newerSeen", () => {
  it("an older extension is told the store's version; the same or a newer one is told nothing", async () => {
    const st = memory();
    const sv = server(health({ chrome: "0.11.0", firefox: "", edge: "", safari: "" }));
    await lookForNewer({ fetch: sv.fetch, storage: st, instance: INSTANCE, store: "chrome", now: 1000 });
    expect(sv.calls).toHaveLength(1);
    expect(sv.calls[0]!.url).toBe(`${INSTANCE}/api/health`);
    expect(sv.calls[0]!.init.credentials).toBe("omit");
    expect(await newerSeen(st, "chrome", "0.10.3")).toBe("0.11.0");
    expect(await newerSeen(st, "chrome", "0.11.0")).toBeNull();
    expect(await newerSeen(st, "chrome", "0.12.0")).toBeNull();
    // what was learned for one store says nothing about another
    expect(await newerSeen(st, "firefox", "0.10.3")).toBeNull();
  });
  it("a store with nothing published tells nothing", async () => {
    const st = memory();
    await lookForNewer({ fetch: server(health({ chrome: "0.11.0", firefox: "", edge: "", safari: "" })).fetch, storage: st, instance: INSTANCE, store: "firefox", now: 1000 });
    expect(await newerSeen(st, "firefox", "0.1.0")).toBeNull();
  });
  it("looks once a day", async () => {
    const st = memory();
    const sv = server(health({ chrome: "0.11.0" }));
    await lookForNewer({ fetch: sv.fetch, storage: st, instance: INSTANCE, store: "chrome", now: 1000 });
    await lookForNewer({ fetch: sv.fetch, storage: st, instance: INSTANCE, store: "chrome", now: 1000 + NEWER_EVERY_MS - 1 });
    expect(sv.calls).toHaveLength(1);
    await lookForNewer({ fetch: sv.fetch, storage: st, instance: INSTANCE, store: "chrome", now: 1000 + NEWER_EVERY_MS });
    expect(sv.calls).toHaveLength(2);
  });
  it("a look that fails keeps what was known, says nothing new, and is tried again after half an hour", async () => {
    const st = memory();
    await lookForNewer({ fetch: server(health({ chrome: "0.11.0" })).fetch, storage: st, instance: INSTANCE, store: "chrome", now: 1000 });
    const later = 1000 + NEWER_EVERY_MS;
    let n = 0;
    const down = async () => (n++, Promise.reject(new TypeError("Failed to fetch")));
    await expect(lookForNewer({ fetch: down, storage: st, instance: INSTANCE, store: "chrome", now: later })).resolves.toBeUndefined();
    expect(await newerSeen(st, "chrome", "0.10.3")).toBe("0.11.0");
    await lookForNewer({ fetch: down, storage: st, instance: INSTANCE, store: "chrome", now: later + NEWER_RETRY_MS - 1 });
    expect(n).toBe(1);
    await lookForNewer({ fetch: server("<html>not json", 200).fetch, storage: st, instance: INSTANCE, store: "chrome", now: later + NEWER_RETRY_MS });
    await lookForNewer({ fetch: server("no", 500).fetch, storage: st, instance: INSTANCE, store: "chrome", now: later + 2 * NEWER_RETRY_MS });
    expect(await newerSeen(st, "chrome", "0.10.3")).toBe("0.11.0");
    // nothing known at all and the server is down: nothing to tell
    const empty = memory();
    await lookForNewer({ fetch: down, storage: empty, instance: INSTANCE, store: "chrome", now: 5 });
    expect(await newerSeen(empty, "chrome", "0.10.3")).toBeNull();
    expect((empty.m[NEWER_KEY] as { ok: boolean }).ok).toBe(false);
  });
});
