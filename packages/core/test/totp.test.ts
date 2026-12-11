import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, hasTotp, parseTotp, totpCode, totpUri } from "../src/index.ts";

const ascii = (s: string) => base32Encode(new TextEncoder().encode(s));
const S1 = ascii("12345678901234567890");
const S256 = ascii("12345678901234567890123456789012");
const S512 = ascii("1234567890123456789012345678901234567890123456789012345678901234");

// RFC 6238 Appendix B
const VECTORS: [number, string, string, string][] = [
  [59, "94287082", "46119246", "90693936"],
  [1111111109, "07081804", "68084774", "25091201"],
  [1111111111, "14050471", "67062674", "99943326"],
  [1234567890, "89005924", "91819424", "93441116"],
  [2000000000, "69279037", "90698825", "38618901"],
  [20000000000, "65353130", "77737706", "47863826"],
];

describe("TOTP", () => {
  it("matches the RFC 6238 test vectors for SHA1, SHA256 and SHA512", async () => {
    for (const [t, c1, c256, c512] of VECTORS) {
      expect((await totpCode({ secret: S1, algorithm: "SHA1", digits: 8, period: 30 }, t * 1000)).code).toBe(c1);
      expect((await totpCode({ secret: S256, algorithm: "SHA256", digits: 8, period: 30 }, t * 1000)).code).toBe(c256);
      expect((await totpCode({ secret: S512, algorithm: "SHA512", digits: 8, period: 30 }, t * 1000)).code).toBe(c512);
    }
  });

  it("6 digits, 30 / 60 s periods and the seconds left", async () => {
    const six = await totpCode(`otpauth://totp/x?secret=${S1}`, 59_000);
    expect(six).toEqual({ code: "287082", remaining: 1, period: 30 });
    const sixty = await totpCode(`otpauth://totp/x?secret=${S1}&period=60&digits=8`, 59_000);
    // counter 0 with a 60 s period
    expect(sixty).toEqual({ code: "84755224", remaining: 1, period: 60 });
  });

  it("parses otpauth URIs (issuer, account, algorithm) and bare secrets, and round-trips", () => {
    const t = parseTotp("otpauth://totp/ACME%20Co:john@example.com?secret=jbsw y3dp-ehpk3pxp&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60");
    expect(t).toEqual({ secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA256", digits: 8, period: 60, issuer: "ACME Co", account: "john@example.com" });
    expect(parseTotp(totpUri(t))).toEqual(t);
    expect(parseTotp("jbsw y3dp ehpk 3pxp")).toEqual({ secret: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30 });
    expect(totpUri(parseTotp("JBSWY3DPEHPK3PXP"))).toBe("otpauth://totp/CAP%20SECURITY?secret=JBSWY3DPEHPK3PXP");
  });

  it("refuses HOTP, Steam, bad base32 and odd parameters", () => {
    expect(() => parseTotp("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")).toThrow("HOTP");
    expect(() => parseTotp("steam://ABC")).toThrow("Steam");
    expect(() => parseTotp("not base32!")).toThrow("base32");
    expect(() => parseTotp("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5")).toThrow("digits");
    expect(() => parseTotp("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")).toThrow("algorithm");
    expect(hasTotp({ totp: "JBSWY3DPEHPK3PXP" })).toBe(true);
    expect(hasTotp({ totp: "nope!" })).toBe(false);
    expect(hasTotp({})).toBe(false);
  });

  it("a secret too short to hold a single byte is refused", () => {
    expect(() => base32Decode("A")).toThrow("too short");
    expect(hasTotp({ totp: "A" })).toBe(false);
  });

  it("base32 round-trips", () => {
    const b = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255, 7]);
    expect(base32Decode(base32Encode(b))).toEqual(b);
  });
});

it("1433 わざと落ちる試し", () => { expect(1).toBe(2); });
