// #2175: "save this login?" after a sign-in form is sent.
import { describe, expect, it } from "vitest";
import { INLINE_ORIGINS, inlineScripts } from "../src/inline-setup.ts";
import { parseEnvelope, parseInlineRequest } from "../src/protocol.ts";
import { SAVE_OFFER_TTL_MS, addNever, existingLogin, pendingFrom, saveVerdict } from "../src/save-offer.ts";

const login = (url: string, username: string, password: string, extra: Record<string, unknown> = {}) => ({ body: { title: "x", url, username, password, ...extra }, deleted: false });
const NOW = 1_800_000_000_000;

describe("parse", () => {
  it("accepts an offer with a password, nothing else", () => {
    expect(parseInlineRequest({ op: "offer", username: "a@b.c", password: "pw" })).toEqual({ op: "offer", username: "a@b.c", password: "pw" });
    expect(parseInlineRequest({ op: "offer", username: "a", password: "" })).toBeNull();
    expect(parseInlineRequest({ op: "offer", username: 1, password: "pw" })).toBeNull();
    expect(parseInlineRequest({ op: "offer", username: "a", password: "x".repeat(1025) })).toBeNull();
  });
  it("the popup decides with a word only (no password travels)", () => {
    expect(parseEnvelope({ seq: 1, req: { op: "saveDecide", decision: "save" } })?.req).toEqual({ op: "saveDecide", decision: "save" });
    expect(parseEnvelope({ seq: 1, req: { op: "saveDecide", decision: "save", password: "x" } })).toBeNull();
    expect(parseEnvelope({ seq: 1, req: { op: "saveDecide", decision: "always" } })).toBeNull();
  });
});

describe("pendingFrom", () => {
  it("keeps the frame's origin and trims the username", () => {
    expect(pendingFrom("https://shop.example.com/login?next=/", "  me@x.jp ", "pw", NOW)).toEqual({ origin: "https://shop.example.com", username: "me@x.jp", password: "pw", at: NOW });
    expect(pendingFrom("https://shop.example.com/", "me", "", NOW)).toBeNull();
  });
});

describe("existingLogin / saveVerdict", () => {
  const p = { origin: "https://shop.example.com", username: "Me@X.jp", password: "new", at: NOW };
  it("asks to save when nothing is saved for the site", () => {
    expect(saveVerdict([login("https://other.example.org", "me@x.jp", "new")], p, [], NOW)).toEqual({ ask: true, update: false });
  });
  it("asks nothing when the same password is saved (username case ignored)", () => {
    expect(saveVerdict([login("https://shop.example.com", "me@x.jp", "new")], p, [], NOW)).toEqual({ ask: false });
  });
  it("offers to update when the password differs", () => {
    expect(saveVerdict([login("https://shop.example.com", "me@x.jp", "old")], p, [], NOW)).toEqual({ ask: true, update: true });
  });
  it("another username on the same site is a new login", () => {
    expect(saveVerdict([login("https://shop.example.com", "other", "old")], p, [], NOW)).toEqual({ ask: true, update: false });
  });
  it("follows the item's match mode (exact host by default)", () => {
    expect(existingLogin([login("https://www.example.com", "me@x.jp", "old")], p)).toBeNull();
    expect(existingLogin([login("https://www.example.com", "me@x.jp", "old", { match: "domain" })], p)).not.toBeNull();
  });
  it("skips deleted items and non-logins", () => {
    expect(existingLogin([{ ...login("https://shop.example.com", "me@x.jp", "old"), deleted: true }], p)).toBeNull();
    expect(existingLogin([login("https://shop.example.com", "me@x.jp", "old", { kind: "note" })], p)).toBeNull();
  });
  it("never sites and stale reports ask nothing", () => {
    expect(saveVerdict([], p, addNever([], "https://shop.example.com"), NOW)).toEqual({ ask: false });
    expect(saveVerdict([], p, [], NOW + SAVE_OFFER_TTL_MS + 1)).toEqual({ ask: false });
  });
});

describe("addNever", () => {
  it("adds the site once", () => {
    const a = addNever([], "https://shop.example.com");
    expect(a.length).toBe(1);
    expect(addNever(a, "https://shop.example.com")).toEqual(a);
  });
});

describe("inlineScripts with the save setting", () => {
  it("the script stays while either setting is on", () => {
    expect(inlineScripts(false, [...INLINE_ORIGINS], true)).toHaveLength(1);
    expect(inlineScripts(false, [...INLINE_ORIGINS], false)).toEqual([]);
    expect(inlineScripts(false, [], true)).toEqual([]);
  });
});
