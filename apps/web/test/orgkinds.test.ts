// #3126: the company's record screen knows every kind the server sends, and no other (apps/web/src/cloud/orgkinds.ts).
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { ORG_KIND_LABEL } from "../src/cloud/orgkinds.ts";
import { orgAuditQs } from "@cap/core/cloud";

const server = readFileSync(new URL("../../server/src/cloud/routes/orgaudit.ts", import.meta.url), "utf8");
const block = /export const ORG_KINDS[^{]*\{([\s\S]*?)\n\};/.exec(server)![1]!;
const serverKinds = [...block.matchAll(/^\s*([a-z_]+):/gm)].map((m) => m[1]);

describe("ORG_KIND_LABEL", () => {
  it("has exactly the server's kinds", () => {
    expect(serverKinds.length).toBeGreaterThan(20);
    expect(Object.keys(ORG_KIND_LABEL).sort()).toEqual([...serverKinds].sort());
  });
  it("has a line for each kind", () => {
    for (const v of Object.values(ORG_KIND_LABEL)) expect(v.length).toBeGreaterThan(5);
  });
});

describe("orgAuditQs", () => {
  it("leaves out what is empty and keeps the order", () => {
    expect(orgAuditQs({})).toBe("");
    expect(orgAuditQs({ kind: "loan_approve", from: "2026-12-01", to: "", before: "42" })).toBe("?from=2026-12-01&kind=loan_approve&before=42");
  });
});
