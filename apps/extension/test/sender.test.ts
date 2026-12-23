import { describe, expect, it } from "vitest";
import { isTrustedPasskeyWindow, isTrustedUiSender, parseEnvelope, passkeySenderOrigin } from "../src/protocol.ts";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const BASE = `chrome-extension://${ID}`;
const PAGES = [`${BASE}/popup.html`];

describe("isTrustedUiSender", () => {
  it("accepts the extension's own popup", () => {
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/popup.html` }, ID, PAGES)).toBe(true);
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/popup.html?x#y`, origin: BASE, frameId: 0 }, ID, PAGES)).toBe(true);
  });
  it("accepts Firefox's moz-extension origin", () => {
    const b = "moz-extension://1234-5678";
    expect(isTrustedUiSender({ id: "cap@example.com", url: `${b}/popup.html` }, "cap@example.com", [`${b}/popup.html`])).toBe(true);
  });
  it("rejects a content script (has a tab)", () => {
    expect(isTrustedUiSender({ id: ID, url: "https://example.com/", tab: { id: 1 } }, ID, PAGES)).toBe(false);
    // even if a compromised renderer forged the URL
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/popup.html`, tab: { id: 1 } }, ID, PAGES)).toBe(false);
  });
  it("rejects another extension", () => {
    expect(isTrustedUiSender({ id: "other", url: "chrome-extension://other/popup.html" }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: "other", url: `${BASE}/popup.html` }, ID, PAGES)).toBe(false);
  });
  it("rejects web pages and other extension pages", () => {
    expect(isTrustedUiSender({ id: ID, url: "https://example.com/popup.html" }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/options.html` }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/offscreen.html` }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/sub/popup.html` }, ID, PAGES)).toBe(false);
  });
  it("rejects a mismatched origin, a sub-frame, or missing data", () => {
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/popup.html`, origin: "https://example.com" }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: ID, url: `${BASE}/popup.html`, frameId: 3 }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: ID }, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender(undefined, ID, PAGES)).toBe(false);
    expect(isTrustedUiSender({ id: "", url: `${BASE}/popup.html` }, "", PAGES)).toBe(false);
  });
});

const DROPPED: unknown[] = [
  null,
  "state",
  { req: { op: "state" } },
  { seq: -1, req: { op: "state" } },
  { seq: 1.5, req: { op: "state" } },
  { seq: 1, req: { op: "export" } },
  { seq: 1, req: { op: "state", extra: 1 } },
  { seq: 1, req: { op: "fill", id: "../x" } },
  { seq: 1, req: { op: "fill", id: "abcdefghijklmnop" } }, // an item id alone could name an item in another vault
  { seq: 1, req: { op: "alias", id: "a/b/c" } },
  { seq: 1, req: { op: "pkDecide", id: "pendingpending01", decision: "approve", item: "abcdefghijklmnop" } },
  { seq: 1, req: { op: "secret", id: "abc", field: "notes" } },
  { seq: 1, req: { op: "unlock", password: "" } },
  { seq: 1, req: { op: "generate", length: 4 } },
  { seq: 1, req: { op: "generate", length: 10000 } },
  { seq: 1, req: { op: "create", title: "t", username: "", password: "", alias: false, fill: false } },
  { seq: 1, req: { op: "search", query: "x".repeat(1000) } },
];

describe("parseEnvelope", () => {
  it("accepts known requests", () => {
    expect(parseEnvelope({ seq: 1, req: { op: "state" } })).toEqual({ seq: 1, req: { op: "state" } });
    // items are named by (vault, id): "<vault id>/<item id>"
    expect(parseEnvelope({ seq: 2, req: { op: "fill", id: "vaultvaultvault1/abcdefghijklmnop" } })?.req).toEqual({ op: "fill", id: "vaultvaultvault1/abcdefghijklmnop" });
    expect(parseEnvelope({ seq: 3, req: { op: "generate", length: 20 } })?.req).toEqual({ op: "generate", length: 20 });
    expect(parseEnvelope({ seq: 4, req: { op: "totp", id: "vaultvaultvault1/abcdefghijklmnop" } })?.req).toEqual({ op: "totp", id: "vaultvaultvault1/abcdefghijklmnop" });
    // #2446: "Read from page" takes no arguments
    expect(parseEnvelope({ seq: 6, req: { op: "readPage" } })?.req).toEqual({ op: "readPage" });
    expect(parseEnvelope({ seq: 6, req: { op: "readPage", tab: 3 } })).toBeNull();
    expect(parseEnvelope({ seq: 5, req: { op: "fillCode", id: "vaultvaultvault1/abcdefghijklmnop" } })?.req).toEqual({ op: "fillCode", id: "vaultvaultvault1/abcdefghijklmnop" });
    // cards and addresses (v0.17): an item reference and nothing else (no data from the popup)
    expect(parseEnvelope({ seq: 6, req: { op: "fillForm", id: "vaultvaultvault1/abcdefghijklmnop" } })?.req).toEqual({ op: "fillForm", id: "vaultvaultvault1/abcdefghijklmnop" });
    expect(parseEnvelope({ seq: 6, req: { op: "fillForm", id: "vaultvaultvault1/abcdefghijklmnop", number: "4242" } })).toBeNull();
    expect(parseEnvelope({ seq: 6, req: { op: "fillForm", id: "../etc" } })).toBeNull();
    expect(parseEnvelope({ seq: 6, req: { op: "totp", id: "x", secret: "y" } })).toBeNull();
    expect(parseEnvelope({ seq: 4, req: { op: "create", title: "t", username: "", password: "p", alias: true, fill: false } })?.req).toMatchObject({
      op: "create",
      alias: true,
    });
  });
  it.each(DROPPED.map((m) => [JSON.stringify(m), m]))("drops %s", (_, m) => expect(parseEnvelope(m)).toBeNull());
});

describe("isTrustedPasskeyWindow", () => {
  const PK = `${BASE}/passkey.html`;
  const wins = new Map<string, number | undefined>([["req1", 7], ["req2", undefined]]);
  const windowOf = (id: string) => (wins.has(id) ? wins.get(id) : null);
  it("accepts the approval window the background opened (it is a tab)", () => {
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#req1`, tab: { id: 3, windowId: 7 }, frameId: 0, origin: BASE }, ID, PK, windowOf)).toBe(true);
    // window id not recorded yet (page connected before windows.create resolved)
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#req2`, tab: { id: 4, windowId: 9 } }, ID, PK, windowOf)).toBe(true);
  });
  it("rejects an unknown request, another window, or a missing fragment", () => {
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#nope`, tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#req1`, tab: { id: 3, windowId: 8 } }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: ID, url: PK, tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
  });
  it("rejects web pages, other extension pages, other extensions and sub-frames", () => {
    expect(isTrustedPasskeyWindow({ id: ID, url: "https://webauthn.io/passkey.html#req1", tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: ID, url: `${BASE}/popup.html#req1`, tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: "other", url: `${PK}#req1`, tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#req1`, tab: { id: 3, windowId: 7 }, frameId: 2 }, ID, PK, windowOf)).toBe(false);
    expect(isTrustedPasskeyWindow({ id: ID, url: `${PK}#req1`, origin: "https://webauthn.io", tab: { id: 3, windowId: 7 } }, ID, PK, windowOf)).toBe(false);
  });
});

describe("passkeySenderOrigin (監査 T-35)", () => {
  const url = "https://login.example.com/signin";
  it("refuses a sender whose tab has no URL string", () => {
    expect(passkeySenderOrigin({ id: ID, tab: { id: 1, url }, frameId: 0, url }, ID)).toBe("https://login.example.com");
    expect(passkeySenderOrigin({ id: ID, tab: { id: 1 }, frameId: 0, url }, ID)).toBeNull();
    expect(passkeySenderOrigin({ id: ID, tab: { id: 1, url: undefined }, frameId: 0, url }, ID)).toBeNull();
    expect(passkeySenderOrigin({ id: ID, tab: { id: 1, url: 42 } as never, frameId: 0, url }, ID)).toBeNull();
    expect(passkeySenderOrigin({ id: ID, tab: { id: 1, url: "not a url" }, frameId: 0, url }, ID)).toBeNull();
  });
});
