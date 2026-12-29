import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { checkSignedZip, checkStoreVersion, compareVersions, placeholderBuild } from "../scripts/cws-publish.mjs";

const zip = Buffer.from("zip bytes");
const sha = createHash("sha256").update(zip).digest("hex");
const list = (h) => Buffer.from(JSON.stringify({ "cap-security-chrome-0.9.0.zip": h }));
const ok = () => ({ identity: "https://github.com/caplogue/cap-security/.github/workflows/release.yml@refs/tags/v0.40.0" });
const base = { zip, zipName: "cap-security-chrome-0.9.0.zip", bundle: {}, trustedRoot: {}, repo: "caplogue/cap-security", tag: "v0.40.0", verify: ok };

describe("cws-publish", () => {
  it("compares versions numerically", () => {
    expect(compareVersions("0.10.0", "0.9.3")).toBe(1);
    expect(compareVersions("0.9.0", "0.9")).toBe(0);
    expect(compareVersions("0.8.0", "0.9.0")).toBe(-1);
  });
  it("passes when the built zip is the signed one", () => {
    expect(checkSignedZip({ ...base, list: list(sha) }).sha256).toBe(sha);
  });
  it("stops when the zip differs, is missing, or the tag differs", () => {
    expect(() => checkSignedZip({ ...base, list: list("0".repeat(64)) })).toThrow(/not the release/);
    expect(() => checkSignedZip({ ...base, list: Buffer.from("{}") })).toThrow(/not in the signed/);
    expect(() => checkSignedZip({ ...base, tag: "v0.41.0", list: list(sha) })).toThrow(/not v0.41.0/);
    expect(() => checkSignedZip({ ...base, list: list(sha), verify: () => { throw new Error("bad signature"); } })).toThrow(/bad signature/);
  });
  it("takes a trial run's branch identity only with trial", () => {
    const main = () => ({ identity: "https://github.com/caplogue/cap-security/.github/workflows/release.yml@refs/heads/main" });
    const trial = { ...base, tag: "v0.0.0-trial.1", list: list(sha), verify: main };
    expect(() => checkSignedZip(trial)).toThrow(/not v0.0.0-trial.1/);
    expect(checkSignedZip({ ...trial, trial: true }).sha256).toBe(sha);
    expect(() => checkSignedZip({ ...base, list: list(sha), trial: true })).toThrow(/trial run on main/);
  });
  it("knows a build that still points at the placeholder vault", () => {
    expect(placeholderBuild('var x="https://vault.example.com"')).toBe(true);
    expect(placeholderBuild('var x="https://vault.operator.test"')).toBe(false);
    // the example in a message (instance-check.ts) is in the store's build too
    expect(placeholderBuild('var m="Check the URL (for example https://vault.example.com).",x="https://vault.operator.test"')).toBe(false);
    expect(placeholderBuild('var m="Check the URL (for example https://vault.example.com).",x="https://vault.example.com"')).toBe(true);
    expect(placeholderBuild('var x="https://vault.operator.test"', '<input placeholder="https://vault.example.com" />')).toBe(true);
  });
  it("stops unless the manifest is above the published version", () => {
    const st = (v, sub) => ({ publishedItemRevisionStatus: { state: "PUBLISHED", distributionChannels: [{ crxVersion: v }] }, submittedItemRevisionStatus: sub });
    expect(checkStoreVersion(st("0.8.0"), "0.9.0").published).toBe("0.8.0");
    expect(() => checkStoreVersion(st("0.9.0"), "0.9.0")).toThrow(/not higher/);
    expect(() => checkStoreVersion(st("0.10.0"), "0.9.0")).toThrow(/not higher/);
    expect(() => checkStoreVersion(st("0.8.0", { state: "PENDING_REVIEW", distributionChannels: [{ crxVersion: "0.9.0" }] }), "0.9.0")).toThrow(/in review/);
    expect(() => checkStoreVersion({ takenDown: true }, "0.9.0")).toThrow(/taken down/);
  });
});
