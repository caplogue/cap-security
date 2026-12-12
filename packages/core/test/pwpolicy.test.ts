import { describe, expect, it } from "vitest";
import { COMMON_PASSWORDS_TEXT } from "../src/common-passwords.ts";
import { CONTEXT_WORDS, checkMasterPasswordBreached, masterPasswordProblem, sha1Hex } from "../src/index.ts";
import { readFileSync } from "node:fs";

describe("master password policy (ASVS V6.2.4・V6.2.11・V6.2.12)", () => {
  it("ships at least 3000 common passwords", () => {
    expect(new Set(COMMON_PASSWORDS_TEXT.split("\n")).size).toBeGreaterThanOrEqual(3000);
  });
  it("refuses password123456 (common core) and capsecurity2026 (context words)", () => {
    expect(masterPasswordProblem("password123456")).toBe("common");
    expect(masterPasswordProblem("capsecurity2026")).toBe("context");
    expect(masterPasswordProblem("CapLogue!2026!")).toBe("context");
    expect(masterPasswordProblem("caplogue-dragon-1")).toBe("context");
    expect(masterPasswordProblem("c@ps3curity-99")).toBe("context");
    expect(masterPasswordProblem("my-vault-password-1")).toBe("context");
  });
  it("refuses the account's own email words", () => {
    expect(masterPasswordProblem("tanaka.hanako1990", "tanaka.hanako@example.jp")).toBe("context");
    expect(masterPasswordProblem("example-2026-!!", "tanaka@example.jp")).toBe("context");
  });
  it("refuses short and common ones", () => {
    expect(masterPasswordProblem("short")).toBe("short");
    expect(masterPasswordProblem("qwertyuiop123")).toBe("common");
    expect(masterPasswordProblem("P@ssw0rd2024!")).toBe("common");
  });
  it("accepts a passphrase", () => {
    expect(masterPasswordProblem("correct horse battery staple")).toBeNull();
    expect(masterPasswordProblem("kitsune-umbrella-7-ramen", "tanaka@example.jp")).toBeNull();
    expect(masterPasswordProblem("my security cap is blue tonight")).toBeNull();
  });
  it("documents the context words in docs/THREAT_MODEL.md", () => {
    const doc = readFileSync(new URL("../../../docs/THREAT_MODEL.md", import.meta.url), "utf8");
    for (const w of CONTEXT_WORDS) expect(doc).toContain(`\`${w}\``);
  });
  it("checks HIBP by k-anonymity and does not block when the lookup fails", async () => {
    const pw = "kitsune-umbrella-7-ramen";
    const h = await sha1Hex(pw);
    const urls: string[] = [];
    const hit = (async (u: string) => {
      urls.push(String(u));
      return new Response(`${h.slice(5)}:42\r\n`);
    }) as unknown as typeof fetch;
    expect(await checkMasterPasswordBreached(pw, hit)).toBe("breached");
    expect(urls[0]).toBe(`https://api.pwnedpasswords.com/range/${h.slice(0, 5)}`);
    const miss = (async () => new Response("0000000000000000000000000000000000A:0\r\n")) as unknown as typeof fetch;
    expect(await checkMasterPasswordBreached(pw, miss)).toBe("clean");
    const down = (async () => {
      throw new Error("offline");
    }) as unknown as typeof fetch;
    expect(await checkMasterPasswordBreached(pw, down)).toBe("unknown");
  });
});
