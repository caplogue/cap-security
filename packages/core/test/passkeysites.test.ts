// #1671: which items could switch to a passkey (matching on the device against the 2factorauth list).
import { describe, expect, it } from "vitest";
import { indexPasskeySites, normalizePasskeySites, passkeyOffers, passkeySiteFor } from "../src/index.ts";

const raw = {
  "example-shop.com": { passwordless: "allowed", documentation: "https://example-shop.com/help/passkeys", regions: ["jp"] },
  "accounts.example-games.jp": { mfa: "allowed", documentation: "http://insecure.example/doc" },
  "store.example.co.uk": { passwordless: "allowed", mfa: "allowed" },
  "wishlist.example": { contact: { twitter: "x" } },
  "Bad Domain!": { passwordless: "allowed" },
  "github.io": { passwordless: "allowed" },
};

describe("passkey site list (#1671)", () => {
  it("keeps only the sites that accept passkeys, https documentation only, sorted", () => {
    const s = normalizePasskeySites(raw);
    expect(Object.keys(s)).toEqual(["accounts.example-games.jp", "example-shop.com", "github.io", "store.example.co.uk"]);
    expect(s["example-shop.com"]).toEqual({ login: true, mfa: false, doc: "https://example-shop.com/help/passkeys" });
    expect(s["accounts.example-games.jp"]).toEqual({ login: false, mfa: true }); // the http link is dropped
    expect(JSON.stringify(normalizePasskeySites({ ...raw }))).toBe(JSON.stringify(s)); // same content → same text
    expect(() => normalizePasskeySites([])).toThrow();
  });

  it("matches by the registrable domain: subdomains both ways, public suffixes respected", () => {
    const idx = indexPasskeySites(normalizePasskeySites(raw));
    expect(passkeySiteFor("https://www.example-shop.com/login", idx)?.domain).toBe("example-shop.com");
    expect(passkeySiteFor("example-shop.com", idx)?.domain).toBe("example-shop.com");
    // the list names a subdomain; the item is on the parent or another subdomain of the same site
    expect(passkeySiteFor("https://example-games.jp/", idx)?.domain).toBe("accounts.example-games.jp");
    expect(passkeySiteFor("https://store.example.co.uk/a", idx)?.domain).toBe("store.example.co.uk");
    // co.uk is a public suffix: another site under it is not the same site
    expect(passkeySiteFor("https://other.co.uk/", idx)).toBeNull();
    // github.io is a public suffix (each user's site is separate): never matched as "the site"
    expect(passkeySiteFor("https://someone.github.io/", idx)).toBeNull();
    expect(passkeySiteFor("https://example-shop.com.evil.example/", idx)).toBeNull();
    expect(passkeySiteFor("", idx)).toBeNull();
    expect(passkeySiteFor("not a url at all", idx)).toBeNull();
  });

  it("offers only items with a password and no passkey", () => {
    const sites = normalizePasskeySites(raw);
    const offers = passkeyOffers(
      [
        { id: "a", title: "Shop", url: "https://www.example-shop.com", password: "pw", hasPasskey: false },
        { id: "b", title: "Shop (done)", url: "https://example-shop.com", password: "pw", hasPasskey: true },
        { id: "c", title: "Games", url: "https://example-games.jp", password: "pw", hasPasskey: false },
        { id: "d", title: "No password", url: "https://example-shop.com", hasPasskey: false },
        { id: "e", title: "Elsewhere", url: "https://nowhere.example", password: "pw", hasPasskey: false },
      ],
      sites,
    );
    expect(offers).toEqual([
      { id: "c", title: "Games", domain: "accounts.example-games.jp", login: false, mfa: true },
      { id: "a", title: "Shop", domain: "example-shop.com", login: true, mfa: false, doc: "https://example-shop.com/help/passkeys" },
    ]);
  });
});
