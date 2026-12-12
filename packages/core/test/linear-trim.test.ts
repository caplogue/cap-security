// #1640 (ASVS V1.3.12): the one-pass replacements of quadratic trims give the same result as the
// regular expressions they replaced, on random inputs biased to the characters that matter.
import { describe, expect, it } from "vitest";
import { toB64url, trimTrailing } from "../src/encoding.ts";
import { trimTrailingCut } from "../src/pwpolicy.ts";

function rnd(alphabet: string[], max: number): string {
  const n = Math.floor(Math.random() * max);
  let s = "";
  for (let i = 0; i < n; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return s;
}

describe("linear trims match the old regular expressions", () => {
  it("trimTrailing = replace(/c+$/, '') for '/', '=', '0'", () => {
    const old: Record<string, RegExp> = { "/": /\/+$/, "=": /=+$/, "0": /0+$/ };
    for (const ch of ["/", "=", "0"]) {
      const alpha = [ch, ch, ch, "a", "b", "\n", "/", "=", "0", "é", "😀"];
      for (let i = 0; i < 3000; i++) {
        const s = rnd(alpha, 24);
        expect(trimTrailing(s, ch)).toBe(s.replace(old[ch]!, ""));
      }
    }
    expect(trimTrailing("", "/")).toBe("");
    expect(trimTrailing("////", "/")).toBe("");
    expect(() => trimTrailing("x", "//")).toThrow();
  });

  it("toB64url still drops the padding only", () => {
    for (let n = 0; n < 40; n++) {
      const b = crypto.getRandomValues(new Uint8Array(n));
      let bin = "";
      for (const x of b) bin += String.fromCharCode(x);
      expect(toB64url(b)).toBe(btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
    }
  });

  it("trimTrailingCut = replace(/[\\d\\s\\p{P}\\p{S}]+$/u, '')", () => {
    const alpha = ["a", "Z", "1", "9", " ", "\t", "!", "$", "_", "€", "😀", "é", "　", "ー", "漢", "\ud800", "-", "."];
    for (let i = 0; i < 5000; i++) {
      const s = rnd(alpha, 20);
      expect(trimTrailingCut(s)).toBe(s.replace(/[\d\s\p{P}\p{S}]+$/u, ""));
    }
  });

  it("stays fast on a long run that is not at the end", () => {
    const s = "=".repeat(200_000) + "x";
    const t = performance.now();
    expect(trimTrailing(s, "=")).toBe(s);
    expect(trimTrailingCut("!".repeat(200_000) + "x")).toHaveLength(200_001);
    expect(performance.now() - t).toBeLessThan(1000);
  });
});
