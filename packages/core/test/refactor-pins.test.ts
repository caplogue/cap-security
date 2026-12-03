// Pins behaviour shared code must keep: one base32 for TOTP secrets and recovery codes.
import { describe, expect, it } from "vitest";
import { base32Decode, base32Encode, parseRecoveryCode, toB64url } from "../src/index.ts";

const ascii = (s: string) => new TextEncoder().encode(s);

describe("base32 (RFC 4648) behind TOTP secrets and recovery codes", () => {
  it("RFC 4648 test vectors, without padding", () => {
    const v: [string, string][] = [["", ""], ["f", "MY"], ["fo", "MZXQ"], ["foo", "MZXW6"], ["foob", "MZXW6YQ"], ["fooba", "MZXW6YTB"], ["foobar", "MZXW6YTBOI"]];
    for (const [plain, b32] of v) expect(base32Encode(ascii(plain))).toBe(b32);
    for (const [plain, b32] of v.slice(2)) expect(new TextDecoder().decode(base32Decode(b32.toLowerCase()))).toBe(plain);
    expect(() => base32Decode("MZ1W")).toThrow("the TOTP secret is not valid base32");
    expect(() => base32Decode("M")).toThrow("the TOTP secret is too short");
  });
  it("a recovery code is the base32 of its 32 bytes in groups of 4 (any case, spaces or dashes)", () => {
    const bytes = Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + 11) & 255);
    const code = base32Encode(bytes).match(/.{1,4}/g)!.join("-");
    expect(toB64url(parseRecoveryCode(code))).toBe(toB64url(bytes));
    expect(toB64url(parseRecoveryCode(code.toLowerCase().replace(/-/g, " ")))).toBe(toB64url(bytes));
    expect(() => parseRecoveryCode(code.replace(/^./, "1"))).toThrow("invalid recovery code");
  });
});
