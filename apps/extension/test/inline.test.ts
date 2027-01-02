// #2176: the icon in login fields — who may ask, which frames see it, which items it lists.
import { describe, expect, it } from "vitest";
import { autofillChoice, INLINE_ORIGINS, inlineEnabled, inlineScripts } from "../src/inline-setup.ts";
import { inlineSender, parseInlineRequest } from "../src/protocol.ts";
import { inlineFrameAllowed, inlineItems } from "../src/site.ts";

const EXT = "abcdefghijklmnop";
const tab = (url: string) => ({ id: 7, url });

describe("inlineSender", () => {
  it("takes the frame from the browser's sender", () => {
    expect(inlineSender({ id: EXT, url: "https://example.com/login", frameId: 0, tab: tab("https://example.com/login") }, EXT)).toEqual({
      tabId: 7, frameId: 0, url: "https://example.com/login", tabUrl: "https://example.com/login",
    });
  });
  it("refuses other extensions, extension pages and senders without a tab, frame or URL", () => {
    expect(inlineSender({ id: "other", url: "https://example.com/", frameId: 0, tab: tab("https://example.com/") }, EXT)).toBeNull();
    expect(inlineSender({ id: EXT, url: `chrome-extension://${EXT}/popup.html`, frameId: 0 }, EXT)).toBeNull();
    expect(inlineSender({ id: EXT, url: `chrome-extension://${EXT}/popup.html`, frameId: 0, tab: tab("https://example.com/") }, EXT)).toBeNull();
    expect(inlineSender({ id: EXT, url: "https://example.com/", tab: tab("https://example.com/") }, EXT)).toBeNull();
    expect(inlineSender({ id: EXT, frameId: 0, tab: tab("https://example.com/") }, EXT)).toBeNull();
    expect(inlineSender({ id: EXT, url: "https://example.com/", frameId: 0, tab: { id: 7 } }, EXT)).toBeNull();
    expect(inlineSender(undefined, EXT)).toBeNull();
  });
});

describe("parseInlineRequest", () => {
  it("knows five questions and nothing else", () => {
    expect(parseInlineRequest({ op: "status" })).toEqual({ op: "status" });
    expect(parseInlineRequest({ op: "list", extra: 1 })).toEqual({ op: "list" });
    expect(parseInlineRequest({ op: "unlock" })).toEqual({ op: "unlock" });
    expect(parseInlineRequest({ op: "auto", id: "v/1" })).toEqual({ op: "auto" }); // the page never says which login
    expect(parseInlineRequest({ op: "pick", id: "v/1" })).toEqual({ op: "pick", id: "v/1" });
    expect(parseInlineRequest({ op: "pick" })).toBeNull();
    expect(parseInlineRequest({ op: "pick", id: "" })).toBeNull();
    expect(parseInlineRequest({ op: "secret", id: "v/1" })).toBeNull();
    expect(parseInlineRequest({ op: "fill", id: "v/1" })).toBeNull();
    expect(parseInlineRequest(null)).toBeNull();
  });
});

describe("inlineFrameAllowed", () => {
  it("the tab's own site over https", () => {
    expect(inlineFrameAllowed("https://example.com/login", "https://example.com/login")).toBe(true);
    expect(inlineFrameAllowed("https://auth.example.com/frame", "https://www.example.com/")).toBe(true);
    expect(inlineFrameAllowed("http://localhost:8080/", "http://localhost:8080/")).toBe(true);
  });
  it("never a frame of another site, never plain http", () => {
    expect(inlineFrameAllowed("https://evil.test/login", "https://example.com/")).toBe(false);
    expect(inlineFrameAllowed("https://example.com/login", "https://evil.test/")).toBe(false);
    expect(inlineFrameAllowed("http://example.com/login", "http://example.com/login")).toBe(false);
    expect(inlineFrameAllowed("http://127.0.0.1:9/", "http://localhost:9/")).toBe(false);
    expect(inlineFrameAllowed("about:blank", "https://example.com/")).toBe(false);
  });
});

describe("inlineItems", () => {
  const it1 = { id: "a", updated_at: 2, body: { title: "Example", url: "https://example.com", username: "alice" } };
  const it2 = { id: "b", updated_at: 1, body: { title: "Login host", url: "https://login.example.com", username: "bob" } };
  const it3 = { id: "c", updated_at: 3, body: { title: "Whole domain", url: "https://example.com", username: "carol", match: "domain" } };
  const it4 = { id: "d", updated_at: 4, body: { title: "Other", url: "https://other.test", username: "dave" } };
  const all = [it1, it2, it3, it4];
  it("lists what fits both the tab and the frame", () => {
    expect(inlineItems(all, "https://example.com/login", "https://example.com/").map((x) => x.id)).toEqual(["c", "a"]);
    // a same-site frame on another host: only an item widened to the whole domain fits both
    expect(inlineItems(all, "https://login.example.com/", "https://www.example.com/").map((x) => x.id)).toEqual(["c"]);
  });
  it("nothing for another site's frame or a page without matches", () => {
    expect(inlineItems(all, "https://other.test/", "https://example.com/")).toEqual([]);
    expect(inlineItems(all, "https://nothing.test/", "https://nothing.test/")).toEqual([]);
  });
});

describe("inlineScripts", () => {
  it("on by default", () => {
    expect(inlineEnabled(undefined)).toBe(true);
    expect(inlineEnabled(true)).toBe(true);
    expect(inlineEnabled(false)).toBe(false);
  });
  it("registers only the granted origins, only while on", () => {
    expect(inlineScripts(true, [])).toEqual([]);
    expect(inlineScripts(false, [...INLINE_ORIGINS])).toEqual([]);
    const [s] = inlineScripts(true, ["https://*/*", "https://vault.example.com/*"]);
    expect(s).toEqual({ id: "cap-inline", js: ["inline.js"], matches: ["https://*/*"], runAt: "document_idle", allFrames: true, world: "ISOLATED" });
  });
});

// #2205: the recommended-setting card (ask once, then one small line, gone after 3 closes)
import { OFFER_CLOSE_LIMIT, offerView, parseOffer } from "../src/inline-setup.ts";

describe("offerView", () => {
  const fresh = parseOffer(undefined);
  it("shows the card to a person who has not been asked and has no grant", () => {
    expect(fresh).toEqual({ asked: false, closed: 0 });
    expect(offerView(true, false, fresh)).toBe("card");
  });
  it("keeps one line after a refusal or Not now, until closed 3 times", () => {
    expect(offerView(true, false, { asked: true, closed: 0 })).toBe("line");
    expect(offerView(true, false, { asked: true, closed: OFFER_CLOSE_LIMIT - 1 })).toBe("line");
    expect(offerView(true, false, { asked: true, closed: OFFER_CLOSE_LIMIT })).toBe("none");
    expect(OFFER_CLOSE_LIMIT).toBe(3);
  });
  it("shows nothing once granted or when the person turned the icon off", () => {
    expect(offerView(true, true, fresh)).toBe("none");
    expect(offerView(false, false, fresh)).toBe("none");
  });
  it("reads broken storage as a fresh offer", () => {
    expect(parseOffer({ asked: "yes", closed: -4 })).toEqual({ asked: false, closed: 0 });
    expect(parseOffer({ asked: true, closed: 2.7 })).toEqual({ asked: true, closed: 2 });
  });
});

describe("autofillChoice (#5169)", () => {
  it("the only login, else the one picked last, else none", () => {
    expect(autofillChoice(["v/a"], [])).toBe("v/a");
    expect(autofillChoice(["v/a", "v/b"], [])).toBeNull();
    expect(autofillChoice(["v/a", "v/b"], ["v/x", "v/b", "v/a"])).toBe("v/b");
    expect(autofillChoice([], ["v/a"])).toBeNull();
  });
});
