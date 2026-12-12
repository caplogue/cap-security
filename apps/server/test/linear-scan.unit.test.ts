// #1640 (ASVS V1.3.12): the one-pass scanners that replaced quadratic regular expressions give the
// same results as those expressions, on random inputs biased to the characters that matter.
import { describe, expect, it } from "vitest";
import { cutFromSlash } from "../src/cloud/pro.ts";
import { firstAddressToken } from "../src/email.ts";
import { addressRuns } from "../src/userdomain.ts";

function rnd(alphabet: string[], max: number): string {
  const n = Math.floor(Math.random() * max);
  let s = "";
  for (let i = 0; i < n; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)];
  return s;
}

describe("linear scanners match the old regular expressions", () => {
  it("cutFromSlash = replace(/\\/.*$/, '')", () => {
    const alpha = ["a", ".", "/", "/", "\n", "\r", " ", " ", "x", " "];
    for (let i = 0; i < 5000; i++) {
      const s = rnd(alpha, 20);
      expect(cutFromSlash(s)).toBe(s.replace(/\/.*$/, ""));
    }
  });

  it("firstAddressToken = /[^\\s,;<>]+@[^\\s,;<>]+/.exec(s)?.[0] ?? ''", () => {
    const alpha = ["a", "b", "@", "@", " ", ",", ";", "<", ">", " ", "\n", ".", "é"];
    for (let i = 0; i < 8000; i++) {
      const s = rnd(alpha, 18);
      expect(firstAddressToken(s)).toBe(/[^\s,;<>]+@[^\s,;<>]+/.exec(s)?.[0] ?? "");
    }
  });

  it("addressRuns = [...s.matchAll(/[a-z0-9._%+-]+@[a-z0-9.-]+/gi)]", () => {
    const alpha = ["a", "Z", "0", ".", "_", "%", "+", "-", "@", "@", " ", ",", "<", ">", "é", "K"];
    for (let i = 0; i < 8000; i++) {
      const s = rnd(alpha, 20);
      expect(addressRuns(s)).toEqual([...s.matchAll(/[a-z0-9._%+-]+@[a-z0-9.-]+/gi)].map((m) => m[0]));
    }
  });

  it("stays fast on long runs with no usable '@' or a line break after the slashes", () => {
    const t = performance.now();
    expect(firstAddressToken("a".repeat(100_000) + "@")).toBe("");
    expect(addressRuns("a".repeat(100_000) + "@")).toEqual([]);
    expect(cutFromSlash("/".repeat(100_000) + "\n")).toBe("/".repeat(100_000) + "\n");
    expect(performance.now() - t).toBeLessThan(1000);
  });
});
