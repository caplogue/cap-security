import { describe, expect, it } from "vitest";
import { allowedRpId, registrableDomain } from "@cap/core";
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
