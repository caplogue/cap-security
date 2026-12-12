import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { allowedRpId, registrableDomain } from "@cap/core";

// a fake WebExtension API for passkey-setup.ts (ext.ts reads globalThis.chrome when imported)
const fake = vi.hoisted(() => {
  const state = {
    storage: {} as Record<string, unknown>,
    granted: new Set<string>(),
    registered: [] as { id: string; matches: string[] }[],
  };
  (globalThis as { chrome?: unknown }).chrome = {
    runtime: { id: "x", getURL: (p: string) => `chrome-extension://x/${p}` },
    storage: {
      local: {
        get: async (keys: string[]) => Object.fromEntries(keys.filter((k) => k in state.storage).map((k) => [k, state.storage[k]])),
        set: async (o: Record<string, unknown>) => void Object.assign(state.storage, o),
        remove: async (k: string | string[]) => void [k].flat().forEach((x) => delete state.storage[x]),
      },
    },
    permissions: {
      contains: async ({ origins }: { origins: string[] }) => origins.every((o) => state.granted.has(o) || state.granted.has("https://*/*") && o.startsWith("https://")),
    },
    scripting: {
      getRegisteredContentScripts: async ({ ids }: { ids: string[] }) => state.registered.filter((r) => ids.includes(r.id)),
      unregisterContentScripts: async ({ ids }: { ids: string[] }) => void (state.registered = state.registered.filter((r) => !ids.includes(r.id))),
      registerContentScripts: async (s: { id: string; matches: string[] }[]) => void state.registered.push(...s),
    },
  };
  return state;
});

import { addPasskeySite, normalizePasskeyHost, passkeyOrigins, passkeyScripts, passkeySiteAllowed, removePasskeySite, syncPasskeyScripts } from "../src/passkey-setup.ts";
import { parsePasskeyMessage, passkeySenderOrigin } from "../src/protocol.ts";

const EXT = "abcdefghijklmnopabcdefghijklmnop";
const ch = "A".repeat(43);
const create = { kind: "create", challenge: ch, rpName: "Example", userId: "dXNlcg", userName: "me@example.com", userDisplayName: "Me", algs: [-7, -257], exclude: [] };

describe("passkey port", () => {
  it("accepts only the top frame of an https tab and takes the origin from the browser", () => {
    const tab = { id: 1, url: "https://login.example.com/signin" };
    expect(passkeySenderOrigin({ id: EXT, tab, frameId: 0, url: "https://login.example.com/signin?x=1" }, EXT)).toBe("https://login.example.com");
    expect(passkeySenderOrigin({ id: EXT, tab, frameId: 3, url: "https://login.example.com/" }, EXT)).toBeNull(); // iframe
    expect(passkeySenderOrigin({ id: EXT, frameId: 0, url: "https://login.example.com/" }, EXT)).toBeNull(); // not in a tab
    expect(passkeySenderOrigin({ id: "other", tab, frameId: 0, url: "https://login.example.com/" }, EXT)).toBeNull();
    expect(passkeySenderOrigin({ id: EXT, tab: { url: "http://example.com/" }, frameId: 0, url: "http://example.com/" }, EXT)).toBeNull(); // http
    expect(passkeySenderOrigin({ id: EXT, tab: { url: "https://evil.example.net/" }, frameId: 0, url: "https://login.example.com/" }, EXT)).toBeNull(); // tab elsewhere
    expect(passkeySenderOrigin({ id: EXT, tab: { url: "http://localhost:8080/" }, frameId: 0, url: "http://localhost:8080/" }, EXT)).toBe("http://localhost:8080");
  });

  it("parses exactly the two request shapes and drops anything else", () => {
    expect(parsePasskeyMessage({ seq: 1, req: create })?.req).toMatchObject({ kind: "create", userName: "me@example.com" });
    expect(parsePasskeyMessage({ seq: 2, req: { kind: "get", challenge: ch, rpId: "example.com", allow: ["Y3JlZA"] } })?.req).toEqual({
      kind: "get", challenge: ch, rpId: "example.com", allow: ["Y3JlZA"],
    });
    // the page cannot pass an origin, a private key or anything extra
    expect(parsePasskeyMessage({ seq: 1, req: { ...create, origin: "https://bank.example" } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { kind: "get", challenge: ch, allow: [], privateKey: "x" } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...create, challenge: "short" } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...create, rpId: "exa mple.com" } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { ...create, algs: ["-7"] } })).toBeNull();
    expect(parsePasskeyMessage({ seq: 1, req: { kind: "delete", challenge: ch } })).toBeNull();
    expect(parsePasskeyMessage({ seq: -1, req: create })).toBeNull();
  });

  it("a page cannot ask for another site's rpId", () => {
    const rp = (origin: string, requested?: string) => allowedRpId(origin, requested, registrableDomain(new URL(origin).hostname));
    expect(rp("https://login.example.com", "example.com")).toBe("example.com");
    expect(rp("https://login.example.com")).toBe("login.example.com");
    expect(rp("https://evil.example.net", "example.com")).toBeNull();
    expect(rp("https://example.com.evil.example.net", "example.com")).toBeNull();
    expect(rp("https://login.example.com", "co.com")).toBeNull();
  });
});

describe("passkeys only on the sites the person added (監査 T-35)", () => {
  beforeEach(() => {
    fake.storage = {};
    fake.granted = new Set();
    fake.registered = [];
  });

  it("never matches every https page", () => {
    expect(passkeyScripts([])).toEqual([]);
    for (const s of passkeyScripts(["login.example.com", "localhost"])) {
      expect(s.matches).toEqual(["https://login.example.com/*", "http://localhost/*"]);
      expect(s.matches.some((m) => m.includes("*/") && !/^https?:\/\/[a-z0-9.-]+\/\*$/.test(m))).toBe(false);
      expect(s.allFrames).toBe(false);
    }
    expect(passkeyOrigins(["a.example.com", "a.example.com"])).toEqual(["https://a.example.com/*"]);
    expect(readFileSync(new URL("../src/passkey-setup.ts", import.meta.url), "utf8")).not.toContain('"https://*/*"');
  });

  it("takes one host from what the person typed and refuses wildcards, IPs, ports and http", () => {
    expect(normalizePasskeyHost(" https://Login.Example.com/signin?x=1 ")).toBe("login.example.com");
    expect(normalizePasskeyHost("example.com")).toBe("example.com");
    expect(normalizePasskeyHost("localhost")).toBe("localhost");
    for (const bad of ["*.example.com", "https://*/*", "http://example.com", "1.2.3.4", "example.com:8443", "com", "", "ftp://example.com", "https://u:p@example.com", "exa mple.com"])
      expect(normalizePasskeyHost(bad), bad).toBeNull();
  });

  it("registers scripts for the added, granted hosts only", async () => {
    fake.granted.add("https://login.example.com/*");
    await addPasskeySite("login.example.com");
    // added but the browser did not grant it: not registered
    await addPasskeySite("bank.example.net");
    const matches = fake.registered.flatMap((r) => r.matches);
    expect(fake.registered.map((r) => r.id).sort()).toEqual(["cap-pk-bridge", "cap-pk-page"]);
    expect(new Set(matches)).toEqual(new Set(["https://login.example.com/*"]));
    expect(await passkeySiteAllowed("https://login.example.com")).toBe(true);
    expect(await passkeySiteAllowed("https://bank.example.net")).toBe(false);
    expect(await passkeySiteAllowed("https://evil.example.org")).toBe(false);
    expect(await passkeySiteAllowed("http://login.example.com")).toBe(false);

    await removePasskeySite("login.example.com");
    expect(fake.registered).toEqual([]);
    expect(await passkeySiteAllowed("https://login.example.com")).toBe(false);
  });

  it("the old all-https switch does not carry over, even with the broad permission still granted", async () => {
    fake.storage.passkeys = true;
    fake.granted.add("https://*/*");
    expect(await syncPasskeyScripts()).toEqual([]);
    expect(fake.registered).toEqual([]);
    expect("passkeys" in fake.storage).toBe(false);
    expect(await passkeySiteAllowed("https://anything.example.com")).toBe(false);
  });

  it("the page's credential says cross-platform, not this device's built-in authenticator", () => {
    const src = readFileSync(new URL("../src/passkey-page.ts", import.meta.url), "utf8");
    expect(src).toContain('"authenticatorAttachment", "cross-platform"');
    expect(src).not.toMatch(/authenticatorAttachment",\s*"platform"/);
  });
});
