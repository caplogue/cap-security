import { describe, expect, it } from "vitest";
import { type FrameReport, chooseFillFrame, hostKey, hostPattern, inlineItems, inlineRelated, isFillableOrigin, itemsForPage, relatedForPage, searchItems, siteKey, siteMatches } from "../src/site.ts";

describe("siteKey", () => {
  it("uses the registrable domain", () => {
    expect(siteKey("https://login.example.com/path")).toBe("example.com");
    expect(siteKey("https://www.example.co.uk/")).toBe("example.co.uk");
    expect(siteKey("example.com")).toBe("example.com");
    expect(siteKey("HTTPS://WWW.EXAMPLE.COM")).toBe("example.com");
  });
  it("keeps exact hosts for IPs and localhost", () => {
    expect(siteKey("http://localhost:8787/")).toBe("localhost");
    expect(siteKey("https://10.0.0.1/")).toBe("10.0.0.1");
    expect(siteKey("https://10.0.0.2/")).not.toBe(siteKey("https://10.0.0.1/"));
    expect(siteKey("http://[::1]:3000/")).toBe("[::1]");
  });
  it("rejects non-web schemes and junk", () => {
    expect(siteKey("javascript:alert(1)")).toBeNull();
    expect(siteKey("file:///etc/passwd")).toBeNull();
    expect(siteKey("chrome://settings")).toBeNull();
    expect(siteKey("data:text/html,hi")).toBeNull();
    expect(siteKey("")).toBeNull();
    expect(siteKey(null)).toBeNull();
    expect(siteKey("https://")).toBeNull();
  });
});

describe("siteMatches: names under a public suffix belong to different owners", () => {
  it.each([
    ["https://shop.example.kyoto.jp/login", "https://evil.kyoto.jp/"],
    ["https://alice.myshopify.com/account", "https://bob.myshopify.com/account"],
    ["https://alice.s3.amazonaws.com/", "https://mallory.s3.amazonaws.com/"],
    ["https://www.a.kawasaki.jp/", "https://www.b.kawasaki.jp/"],
    ["https://alice.github.io/", "https://bob.github.io/"],
  ])("%s does not match %s", (item, page) => {
    expect(siteMatches(item, page)).toBe(false);
    expect(siteMatches(item, page, "domain")).toBe(false);
    expect(chooseFillFrame(item, page, [{ frameId: 0, url: page, top: true, passwords: 1, usernames: 1 }]).ok).toBe(false);
    expect(chooseFillFrame(item, page, [{ frameId: 0, url: page, top: true, passwords: 1, usernames: 1 }], "login", "domain").ok).toBe(false);
  });
  it("subdomains of the same owner match only with match = domain (監査 T-35)", () => {
    expect(siteMatches("https://example.kyoto.jp/", "https://shop.example.kyoto.jp/login")).toBe(false);
    expect(siteMatches("https://example.kyoto.jp/", "https://shop.example.kyoto.jp/login", "domain")).toBe(true);
    expect(siteMatches("https://alice.myshopify.com/", "https://www.alice.myshopify.com/")).toBe(true); // www. aside
  });
});

describe("siteMatches: look-alike and phishing domains never match", () => {
  const item = "https://example.com/login";
  it.each([
    "https://example.com.evil.test/",
    "https://examp1e.com/",
    "https://example-login.com/",
    "https://evil.test/example.com",
    "https://evil.test/?u=https://example.com",
    "https://example.com@evil.test/",
    "https://xn--exmple-cua.com/",
    "https://example.co/",
    "https://example.org/",
  ])("%s does not match example.com", (page) => {
    expect(siteMatches(item, page)).toBe(false);
  });
  it("subdomains match only with match = domain; www. is the same host (監査 T-35)", () => {
    expect(siteMatches(item, "https://accounts.example.com/signin")).toBe(false);
    expect(siteMatches(item, "https://accounts.example.com/signin", "domain")).toBe(true);
    expect(siteMatches("https://www.example.com", "https://example.com")).toBe(true);
    expect(siteMatches("https://login.example.com", "https://www.example.com")).toBe(false);
  });
  it("hostKey: the host without www., IPs and localhost as they are", () => {
    expect(hostKey("https://WWW.Example.com/x")).toBe("example.com");
    expect(hostKey("login.example.com")).toBe("login.example.com");
    expect(hostKey("https://10.0.0.1/")).toBe("10.0.0.1");
    expect(hostKey("http://localhost:8787/")).toBe("localhost");
    expect(hostKey("javascript:alert(1)")).toBeNull();
  });
  it("two tenants of a shared hosting platform do not match", () => {
    expect(siteMatches("https://alice.github.io/", "https://mallory.github.io/")).toBe(false);
    expect(siteMatches("https://a.pages.dev/", "https://b.pages.dev/")).toBe(false);
  });
  it("an item without a URL matches nothing", () => {
    expect(siteMatches(undefined, "https://example.com/")).toBe(false);
    expect(siteMatches("", "")).toBe(false);
  });
});

describe("isFillableOrigin", () => {
  it("https and loopback http only", () => {
    expect(isFillableOrigin("https://example.com/")).toBe(true);
    expect(isFillableOrigin("http://localhost:3000/")).toBe(true);
    expect(isFillableOrigin("http://127.0.0.1/")).toBe(true);
    expect(isFillableOrigin("http://example.com/")).toBe(false);
    expect(isFillableOrigin("ftp://example.com/")).toBe(false);
    expect(isFillableOrigin("about:blank")).toBe(false);
    expect(isFillableOrigin(undefined)).toBe(false);
  });
});

describe("itemsForPage / searchItems", () => {
  const items = [
    { id: "a", updated_at: 1, body: { title: "Example", url: "https://example.com", username: "alice" } },
    { id: "b", updated_at: 3, body: { title: "Example work", url: "https://sso.example.com", username: "a.w" } },
    { id: "c", updated_at: 2, body: { title: "Other", url: "https://example.org", username: "bob" } },
    { id: "d", updated_at: 4, body: null },
    { id: "e", updated_at: 5, body: { title: "No url" } },
  ];
  it("returns only same-host items (www. aside), newest first", () => {
    expect(itemsForPage(items, "https://www.example.com/x").map((i) => i.id)).toEqual(["a"]);
    expect(itemsForPage(items, "https://sso.example.com/x").map((i) => i.id)).toEqual(["b"]);
    expect(itemsForPage(items, "https://example.com.evil.test/")).toEqual([]);
    expect(itemsForPage(items, "chrome://newtab")).toEqual([]);
  });
  it("監査 T-35: a login.example.com item is not offered on www.example.com; a match = domain item is", () => {
    const its = [
      { id: "login", updated_at: 1, body: { title: "Login", url: "https://login.example.com/" } },
      { id: "wide", updated_at: 2, body: { title: "Wide", url: "https://login.example.com/", match: "domain" } },
      { id: "apex", updated_at: 3, body: { title: "Apex", url: "https://example.com/", match: "domain" } },
    ];
    expect(itemsForPage(its, "https://www.example.com/").map((i) => i.id)).toEqual(["apex", "wide"]);
    expect(itemsForPage(its, "https://login.example.com/").map((i) => i.id)).toEqual(["apex", "wide", "login"]);
    // never a look-alike, whatever the mode
    expect(itemsForPage(its, "https://example.com.evil.test/")).toEqual([]);
    expect(itemsForPage([{ id: "x", updated_at: 1, body: { url: "https://example.com/" } }], "https://example.com.evil.test/login")).toEqual([]);
  });
  it("searches title, username and url, skipping tombstones", () => {
    expect(searchItems(items, "bob").map((i) => i.id)).toEqual(["c"]);
    expect(searchItems(items, "EXAMPLE").map((i) => i.id)).toEqual(["a", "b", "c"]);
    expect(searchItems(items, "").length).toBe(4);
  });
  it("puts favorites first (v0.31)", () => {
    const starred = items.map((i) => (i.id === "c" && i.body ? { ...i, body: { ...i.body, favorite: true } } : i));
    expect(searchItems(starred, "EXAMPLE").map((i) => i.id)).toEqual(["c", "a", "b"]);
  });
});

describe("chooseFillFrame", () => {
  const top = (over: Partial<FrameReport> = {}): FrameReport => ({
    frameId: 0,
    url: "https://example.com/login",
    top: true,
    passwords: 1,
    usernames: 1,
    ...over,
  });
  const sub = (over: Partial<FrameReport> = {}): FrameReport => ({
    frameId: 5,
    url: "https://auth.example.com/frame",
    top: false,
    passwords: 1,
    usernames: 1,
    ...over,
  });

  it("code fills go only to a same-site frame with a code field", () => {
    const frames = [top({ passwords: 0, usernames: 1, codes: 0 }), sub({ passwords: 0, usernames: 0, codes: 1 })];
    // another host of the same domain only for a match = domain item (監査 T-35)
    expect(chooseFillFrame("https://example.com", "https://example.com/login", frames, "code").ok).toBe(false);
    expect(chooseFillFrame("https://example.com", "https://example.com/login", frames, "code", "domain")).toEqual({ ok: true, frameId: 5, url: "https://auth.example.com/frame" });
    expect(chooseFillFrame("https://example.com", "https://example.com/login", [top()], "code")).toEqual({ ok: false, reason: "no visible code field on this page" });
    expect(chooseFillFrame("https://example.com", "https://evil.test/", [top({ url: "https://evil.test/", codes: 1 })], "code").ok).toBe(false);
  });
  it("fills the top frame of the item's own site", () => {
    expect(chooseFillFrame("https://example.com", "https://example.com/login", [top()])).toEqual({ ok: true, frameId: 0, url: "https://example.com/login" });
  });
  it("refuses a tab on another site, even if an iframe matches", () => {
    const r = chooseFillFrame("https://example.com", "https://evil.test/", [top({ url: "https://evil.test/", passwords: 0, usernames: 0 }), sub()]);
    expect(r).toEqual({ ok: false, reason: "this item belongs to a different site" });
  });
  it("refuses a look-alike tab", () => {
    expect(chooseFillFrame("https://example.com", "https://examp1e.com/login", [top({ url: "https://examp1e.com/login" })]).ok).toBe(false);
  });
  it("never picks a cross-site iframe", () => {
    const r = chooseFillFrame("https://example.com", "https://example.com/", [
      top({ url: "https://example.com/", passwords: 0, usernames: 0 }),
      sub({ frameId: 7, url: "https://ads.evil.test/frame" }),
    ]);
    expect(r).toEqual({ ok: false, reason: "no visible login form on this page" });
  });
  it("picks a same-site iframe that has the password field", () => {
    const frames = [top({ url: "https://www.example.com/", passwords: 0, usernames: 1 }), sub({ frameId: 9 })];
    expect(chooseFillFrame("https://example.com", "https://www.example.com/", frames, "login", "domain")).toEqual({ ok: true, frameId: 9, url: "https://auth.example.com/frame" });
    // by default the auth.example.com frame is another host: the top frame (www. = same host) gets it
    expect(chooseFillFrame("https://example.com", "https://www.example.com/", frames)).toEqual({ ok: true, frameId: 0, url: "https://www.example.com/" });
    expect(chooseFillFrame("https://login.example.com", "https://www.example.com/", frames)).toEqual({ ok: false, reason: "this item belongs to a different site" });
  });
  it("prefers the top frame when both have a password field", () => {
    const r = chooseFillFrame("https://example.com", "https://example.com/", [sub({ frameId: 3 }), top({ url: "https://example.com/" })]);
    expect(r).toMatchObject({ ok: true, frameId: 0 });
  });
  it("refuses plain http and non-web tabs", () => {
    expect(chooseFillFrame("http://example.com", "http://example.com/", [top({ url: "http://example.com/" })])).toEqual({
      ok: false,
      reason: "this page is not served over https",
    });
    expect(chooseFillFrame("https://example.com", "chrome://settings", []).ok).toBe(false);
  });
  it("refuses when the top frame's origin no longer matches the tab (navigated)", () => {
    expect(chooseFillFrame("https://example.com", "https://example.com/a", [top({ url: "https://other.example.com/b" })])).toEqual({
      ok: false,
      reason: "the page changed; try again",
    });
  });
  it("ignores an http iframe of the same site and frames lying about being top", () => {
    expect(
      chooseFillFrame("https://example.com", "https://example.com/", [
        top({ url: "https://example.com/", passwords: 0, usernames: 0 }),
        sub({ url: "http://auth.example.com/" }),
        sub({ frameId: 4, top: true }),
      ]).ok,
    ).toBe(false);
  });
  it("refuses an item without a website", () => {
    expect(chooseFillFrame(undefined, "https://example.com/", [top()])).toEqual({ ok: false, reason: "the item has no website" });
  });
  it("refuses when no frame has a visible field", () => {
    expect(chooseFillFrame("https://example.com", "https://example.com/", [top({ passwords: 0, usernames: 0 })]).ok).toBe(false);
  });
});

describe("hostPattern", () => {
  it("drops port and path", () => {
    expect(hostPattern("https://vault.example.com/x")).toBe("https://vault.example.com/*");
    expect(hostPattern("http://localhost:8787")).toBe("http://localhost/*");
  });
});

describe("keyboard shortcut (監査 T-35)", () => {
  it("the fill-login command never fills by itself: it only opens the popup", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(new URL("../src/background.ts", import.meta.url), "utf8");
    const at = src.indexOf("ext.commands?.onCommand.addListener");
    expect(at).toBeGreaterThan(0);
    const end = src.indexOf("\n});", at);
    const handler = src.slice(at, end);
    expect(handler).toContain("openPopup");
    expect(handler).not.toMatch(/\bfill\w*\(/);
    expect(handler).not.toMatch(/executeScript/);
  });
});

describe("chooseFillFrame: the frame the field icon was clicked in (#2176)", () => {
  const frames = [
    { frameId: 0, url: "https://example.com/", top: true, passwords: 1, usernames: 1 },
    { frameId: 4, url: "https://example.com/frame", top: false, passwords: 1, usernames: 1 },
    { frameId: 5, url: "https://evil.test/frame", top: false, passwords: 1, usernames: 1 },
  ];
  it("goes to the asked frame when it is a candidate", () => {
    expect(chooseFillFrame("https://example.com", "https://example.com/", frames, "login", "host", 4)).toEqual({ ok: true, frameId: 4, url: "https://example.com/frame" });
  });
  it("never to a frame that is not a candidate", () => {
    expect(chooseFillFrame("https://example.com", "https://example.com/", frames, "login", "host", 5)).toEqual({ ok: true, frameId: 0, url: "https://example.com/" });
    expect(chooseFillFrame("https://example.com", "https://example.com/", frames)).toEqual({ ok: true, frameId: 0, url: "https://example.com/" });
  });
});

// #2533: 楽天証券のトップ（www.rakuten-sec.co.jp）で、member. に保存した項目が候補に出なかった
describe("logins of the same site saved for another address (#2533)", () => {
  const it2 = (id: string, url: string, match?: string, t = 1) => ({ id, body: { title: id, url, username: "u", ...(match ? { match } : {}) }, updated_at: t });
  const items = [
    it2("bare", "rakuten-sec.co.jp"),
    it2("www", "https://www.rakuten-sec.co.jp/ITS/V_ACT_Login.html"),
    it2("member", "https://member.rakuten-sec.co.jp/app/login", undefined, 3),
    it2("member-wide", "https://member.rakuten-sec.co.jp/", "domain", 2),
    it2("ichiba", "https://www.rakuten.co.jp/"),
    it2("card", "https://www.rakuten-card.co.jp/"),
    it2("lookalike", "https://rakuten-sec.co.jp.example.com/"),
    it2("ip", "https://10.0.0.1/"),
  ];
  const page = "https://www.rakuten-sec.co.jp/";
  it("www and no www are the same address: both fill", () => {
    expect(itemsForPage(items, page).map((x) => x.id).sort()).toEqual(["bare", "member-wide", "www"]);
    expect(itemsForPage(items, "https://rakuten-sec.co.jp/").map((x) => x.id).sort()).toEqual(["bare", "member-wide", "www"]);
  });
  it("another host of the same registrable domain is offered as related (not filled as it is)", () => {
    expect(relatedForPage(items, page).map((x) => x.id)).toEqual(["member"]);
    expect(siteMatches("https://member.rakuten-sec.co.jp/app/login", page)).toBe(false);
  });
  it("other registrable domains and look-alikes are never related", () => {
    const ids = relatedForPage(items, page).map((x) => x.id);
    for (const x of ["ichiba", "card", "lookalike", "ip"]) expect(ids).not.toContain(x);
    expect(relatedForPage(items, "https://www.rakuten.co.jp/").map((x) => x.id)).toEqual([]);
  });
  it("nothing is related on an IP address or localhost", () => {
    expect(relatedForPage([it2("a", "https://10.0.0.1/x"), it2("b", "http://localhost:3000/")], "https://10.0.0.1/")).toEqual([]);
    expect(relatedForPage([it2("b", "http://localhost:3000/")], "http://localhost:8080/")).toEqual([]);
  });
  it("the field icon lists related logins only for frames of the tab's own site", () => {
    expect(inlineRelated(items, page, page).map((x) => x.id)).toEqual(["member"]);
    expect(inlineRelated(items, "https://evil.example/", page)).toEqual([]);
    expect(inlineRelated(items, "http://www.rakuten-sec.co.jp/", page)).toEqual([]);
    // what fills as it is and what is only related never overlap
    const filled = inlineItems(items, page, page).map((x) => x.id);
    expect(filled.filter((x) => inlineRelated(items, page, page).some((y) => y.id === x))).toEqual([]);
  });
  it("once widened to the domain, the related item fills (and is no longer related)", () => {
    const wide = items.map((x) => (x.id === "member" ? { ...x, body: { ...x.body, match: "domain" } } : x));
    expect(itemsForPage(wide, page).map((x) => x.id)).toContain("member");
    expect(relatedForPage(wide, page)).toEqual([]);
  });
});
