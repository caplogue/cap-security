// /.well-known/security.txt (RFC 9116, src/routes/web.ts). Only when SECURITY_CONTACT is set.
import { describe, expect, inject, it } from "vitest";
import { pgpKey, SECURITY_TXT_DAYS, securityTxt } from "../src/routes/web.ts";

describe("security.txt", () => {
  const now = Date.UTC(2026, 11, 2, 15, 30);
  it("writes the fields, with Expires ahead and on a day boundary", () => {
    const t = securityTxt(
      { SECURITY_CONTACT: "mailto:security@example.test", SECURITY_POLICY: "https://example.test/policy" },
      "https://vault.example.test/.well-known/security.txt",
      "https://vault.example.test",
      now,
    )!;
    expect(t).toBe(
      [
        "Contact: mailto:security@example.test",
        `Expires: ${new Date(Date.UTC(2026, 11, 2) + SECURITY_TXT_DAYS * 864e5).toISOString().replace(".000Z", "Z")}`,
        "Preferred-Languages: en, ja",
        "Canonical: https://vault.example.test/.well-known/security.txt",
        "Policy: https://example.test/policy",
        "",
      ].join("\n"),
    );
    // RFC 9116: Expires less than a year away
    const exp = Date.parse(/Expires: (\S+)/.exec(t)![1]!);
    expect(exp).toBeGreaterThan(now);
    expect(exp - now).toBeLessThan(365 * 864e5);
  });

  it("no contact, or one that is not mailto:/https:, means no file; a bad policy is left out", () => {
    expect(securityTxt({}, "https://a.test/", "", now)).toBeNull();
    expect(securityTxt({ SECURITY_CONTACT: "javascript:alert(1)" }, "https://a.test/", "", now)).toBeNull();
    expect(securityTxt({ SECURITY_CONTACT: "mailto:a@a.test\nContact: x" }, "https://a.test/", "", now)).toBeNull();
    const t = securityTxt({ SECURITY_CONTACT: "https://a.test/report", SECURITY_POLICY: "http://a.test/p" }, "https://a.test/x", "", now)!;
    expect(t).toContain("Canonical: https://a.test/.well-known/security.txt");
    expect(t).not.toContain("Policy:");
  });

  it("the server serves it as text with the headers, and /security.txt points to it", async () => {
    const base = inject("baseUrl");
    const r = await fetch(`${base}/.well-known/security.txt`);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(r.headers.get("x-content-type-options")).toBe("nosniff");
    const t = await r.text();
    expect(t).toMatch(/^Contact: mailto:security@example\.test\nExpires: \d{4}-\d\d-\d\dT00:00:00Z\n/);
    const old = await fetch(`${base}/security.txt`, { redirect: "manual" });
    expect(old.status).toBe(301);
    expect(old.headers.get("location")).toBe("/.well-known/security.txt");
  });
});

describe("Encryption (audit T-27)", () => {
  const base = { SECURITY_CONTACT: "mailto:security@example.test" };
  it("adds the Encryption line only for an https:// key URL", () => {
    const t = securityTxt({ ...base, SECURITY_ENCRYPTION: "https://vault.example.test/.well-known/pgp-key.txt" }, "https://a.test/", "", 0)!;
    expect(t).toContain("\nEncryption: https://vault.example.test/.well-known/pgp-key.txt\n");
    expect(securityTxt({ ...base, SECURITY_ENCRYPTION: "" }, "https://a.test/", "", 0)).not.toContain("Encryption:");
    expect(securityTxt({ ...base, SECURITY_ENCRYPTION: "http://a.test/k" }, "https://a.test/", "", 0)).not.toContain("Encryption:");
    expect(securityTxt({ ...base, SECURITY_ENCRYPTION: "https://a.test/k\nContact: x" }, "https://a.test/", "", 0)).not.toContain("Encryption:");
    expect(securityTxt({ ...base, SECURITY_ACKNOWLEDGMENTS: "https://example.test/security/thanks/" }, "https://a.test/", "", 0)).toContain("Acknowledgments: https://example.test/security/thanks/\n");
    expect(securityTxt(base, "https://a.test/", "", 0)).not.toContain("Acknowledgments:");
    expect(securityTxt({ ...base, SECURITY_ACKNOWLEDGMENTS: "http://a.test/t" }, "https://a.test/", "", 0)).not.toContain("Acknowledgments:");
  });

  it("serves only an armored public key", () => {
    const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEabc\n=xyz\n-----END PGP PUBLIC KEY BLOCK-----";
    expect(pgpKey({ SECURITY_PGP_KEY: key })).toBe(key + "\n");
    expect(pgpKey({})).toBeNull();
    expect(pgpKey({ SECURITY_PGP_KEY: key.replaceAll("PUBLIC", "PRIVATE") })).toBeNull();
    expect(pgpKey({ SECURITY_PGP_KEY: key + "\n" + key })).toBeNull();
    expect(pgpKey({ SECURITY_PGP_KEY: "<script>" })).toBeNull();
  });
});
