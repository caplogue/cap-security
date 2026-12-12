// docs/VALIDATION.md is the written form of the input rules and limits (ASVS V2.1.1–V2.1.3, #1457):
// every POLICY key must be listed there, so a new limit cannot be added without documenting it.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { POLICY } from "../src/config.ts";

const doc = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "docs", "VALIDATION.md"), "utf8");

describe("docs/VALIDATION.md", () => {
  it("lists every POLICY key", () => {
    const missing = Object.keys(POLICY).filter((k) => !doc.includes(`\`${k}\``));
    expect(missing).toEqual([]);
  });
  it("names the code of each section", () => {
    for (const s of ["## 1. Single values (V2.1.1)", "## 2. Values that must agree with each other (V2.1.2)", "## 3. Limits per user and for the whole service (V2.1.3)"]) expect(doc).toContain(s);
  });
});
