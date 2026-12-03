import { describe, expect, it } from "vitest";
import { ALIAS_LOCAL_RE, ALIAS_WORDS, COMMITMENT_RE, aliasCommitment, generateAliasLocal, newAliasNonce } from "../src/alias.ts";
import { type SenderStat, classifySenders, espOf, registrableDomain, siteOf } from "../src/leak.ts";

const s = (domain: string, o: Partial<SenderStat> = {}): SenderStat => ({
  domain,
  count: 1,
  verified: 1,
  esp: 0,
  first_seen: 1,
  last_seen: 1,
  ...o,
});

describe("registrableDomain / siteOf", () => {
  it("cuts to eTLD+1", () => {
    expect(registrableDomain("mail.shop.example.com")).toBe("example.com");
    expect(registrableDomain("Example.COM.")).toBe("example.com");
    expect(registrableDomain("news.example.co.uk")).toBe("example.co.uk");
    expect(registrableDomain("a.b.example.co.jp")).toBe("example.co.jp");
    expect(registrableDomain("someone.github.io")).toBe("someone.github.io");
  });
  it("follows the full Public Suffix List", () => {
    // geographic and city suffixes: every name under them is a separate owner
    expect(registrableDomain("shop.example.kyoto.jp")).toBe("example.kyoto.jp");
    expect(registrableDomain("evil.kyoto.jp")).toBe("evil.kyoto.jp");
    expect(registrableDomain("kyoto.jp")).toBeNull();
    // hosting platforms missing from the old hand-picked set
    expect(registrableDomain("alice.myshopify.com")).toBe("alice.myshopify.com");
    expect(registrableDomain("bob.myshopify.com")).toBe("bob.myshopify.com");
    expect(registrableDomain("bucket.s3.amazonaws.com")).toBe("bucket.s3.amazonaws.com");
    // wildcard rule (*.kawasaki.jp) and its exception (!city.kawasaki.jp)
    expect(registrableDomain("www.example.kawasaki.jp")).toBe("www.example.kawasaki.jp");
    expect(registrableDomain("example.kawasaki.jp")).toBeNull();
    expect(registrableDomain("www.city.kawasaki.jp")).toBe("city.kawasaki.jp");
    // internationalised suffixes arrive as punycode from URL().hostname
    expect(registrableDomain(new URL("https://www.example.東京.jp/").hostname)).toBe(new URL("https://example.東京.jp/").hostname);
    // TLDs not on the list fall back to the "*" rule
    expect(registrableDomain("a.example.invalidtld")).toBe("example.invalidtld");
  });
  it("rejects junk and bare suffixes", () => {
    expect(registrableDomain("github.io")).toBeNull();
    expect(registrableDomain("com")).toBeNull();
    expect(registrableDomain("co.uk")).toBeNull();
    expect(registrableDomain("localhost")).toBeNull();
    expect(registrableDomain("not a host")).toBeNull();
    expect(registrableDomain("")).toBeNull();
  });
  it("reads URLs and bare hosts", () => {
    expect(siteOf("https://login.example.org/path?q=1")).toBe("example.org");
    expect(siteOf("accounts.example.net")).toBe("example.net");
    expect(siteOf("")).toBeNull();
    expect(siteOf(undefined)).toBeNull();
    expect(siteOf("http://[::1]/")).toBeNull();
  });
  it("knows ESPs by registrable domain", () => {
    expect(espOf("bounce.sendgrid.net")).toBe("SendGrid");
    expect(espOf("eu-west-1.amazonses.com")).toBe("Amazon SES");
    expect(espOf("mcsv.net")).toBe("Mailchimp");
    expect(espOf("example.com")).toBeNull();
    expect(espOf(null)).toBeNull();
  });
});

describe("classifySenders", () => {
  it("the site and its subdomains are expected", () => {
    const r = classifySenders("https://www.example.com/login", [s("example.com"), s("mail.example.com"), s("news.example.com", { verified: 0 })]);
    expect(r.site).toBe("example.com");
    expect(r.guessed).toBe(false);
    expect(r.leaked).toBe(false);
    expect(r.findings.every((f) => f.verdict === "expected")).toBe(true);
  });

  it("an authenticated unrelated sender is a leak", () => {
    const r = classifySenders("example.com", [s("example.com"), s("spam-marketing.example.net", { count: 4 })]);
    expect(r.leaked).toBe(true);
    expect(r.findings[0]).toEqual({ domain: "spam-marketing.example.net", verdict: "leak", count: 4, via: [] });
  });

  it("a forged From (no authentication) never raises a leak", () => {
    const r = classifySenders("example.com", [s("example.com"), s("example.org", { verified: 0, esp: 0, count: 50 })]);
    expect(r.leaked).toBe(false);
    expect(r.findings.find((f) => f.domain === "example.org")!.verdict).toBe("unverified");
  });

  it("ESP-only authentication is a possible leak, not a leak", () => {
    const r = classifySenders("example.com", [s("other.example", { verified: 0, esp: 2, via: ["SendGrid"] })]);
    expect(r.leaked).toBe(false);
    expect(r.findings[0]).toMatchObject({ verdict: "possible_leak", via: ["SendGrid"] });
  });

  it("an ESP sending for the site itself is expected (From domain is compared, not the envelope)", () => {
    const r = classifySenders("example.com", [s("example.com", { verified: 0, esp: 1, via: ["Amazon SES"] })]);
    expect(r.findings[0]!.verdict).toBe("expected");
  });

  it("without a site, the earliest authenticated sender is the guess", () => {
    const r = classifySenders(null, [
      s("example.org", { verified: 0, first_seen: 1 }), // forged and earliest: not used as the baseline
      s("shop.example.com", { first_seen: 5 }),
      s("broker.example.net", { first_seen: 9 }),
    ]);
    expect(r).toMatchObject({ site: "example.com", guessed: true, leaked: true });
    expect(r.findings.map((f) => [f.domain, f.verdict])).toEqual([
      ["broker.example.net", "leak"],
      ["example.org", "unverified"],
      ["shop.example.com", "expected"],
    ]);
  });

  it("nothing to compare with → unknown", () => {
    const r = classifySenders(null, [s("example.com", { verified: 0 })]);
    expect(r).toMatchObject({ site: null, guessed: false, leaked: false });
    expect(r.findings[0]!.verdict).toBe("unknown");
    expect(classifySenders(null, []).findings).toEqual([]);
  });
});

describe("alias addresses", () => {
  it("word list has 256 distinct words that fit the pattern", () => {
    expect(new Set(ALIAS_WORDS).size).toBe(256);
    for (const w of ALIAS_WORDS) expect(w).toMatch(/^[a-z]{2,10}$/);
  });
  it("generates well-formed, varied local parts", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const l = generateAliasLocal();
      expect(l).toMatch(ALIAS_LOCAL_RE);
      seen.add(l);
    }
    expect(seen.size).toBe(200);
  });
  it("commitment depends on alias, site and nonce", async () => {
    const n = newAliasNonce();
    expect(n).toMatch(/^[A-Za-z0-9_-]{22}$/);
    const c = await aliasCommitment("maple.otter.k3x9@alias.example.com", "example.com", n);
    expect(c).toMatch(COMMITMENT_RE);
    expect(await aliasCommitment("MAPLE.otter.k3x9@alias.example.com", "Example.com", n)).toBe(c); // case-insensitive
    expect(await aliasCommitment("maple.otter.k3x9@alias.example.com", "example.org", n)).not.toBe(c);
    expect(await aliasCommitment("maple.otter.k3x9@alias.example.com", "example.com", newAliasNonce())).not.toBe(c);
    // the separator keeps (alias, site) boundaries apart
    expect(await aliasCommitment("ab", "c", n)).not.toBe(await aliasCommitment("a", "bc", n));
  });
});
