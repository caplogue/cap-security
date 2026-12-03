// /.well-known/security.txt (RFC 9116, src/routes/web.ts). Only when SECURITY_CONTACT is set.
import { describe, expect, inject, it } from "vitest";
import { SECURITY_TXT_DAYS, securityTxt } from "../src/routes/web.ts";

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
    expect(t).toMatch(/^Contact: mailto:security@caplogue\.com\nExpires: \d{4}-\d\d-\d\dT00:00:00Z\n/);
    const old = await fetch(`${base}/security.txt`, { redirect: "manual" });
    expect(old.status).toBe(301);
    expect(old.headers.get("location")).toBe("/.well-known/security.txt");
  });
});
