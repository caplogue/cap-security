// #3502: release.yml adds the previous release's signed lists to src/release-hashes.json before
// building the extension. Only lists whose Sigstore signature verifies get in (real v0.40.0 files,
// checked offline against the trusted root saved with them).
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
// @ts-expect-error a plain .mjs of the build scripts
import { addRelease } from "../scripts/release-hashes.mjs";
// @ts-expect-error a plain .mjs of the build scripts
import { assertReleaseLists } from "../scripts/release-check.mjs";

const FIX = join(__dirname, "fixtures", "release-v0.40.0");
const EMPTY = '{ "releases": [] }\n';
let work: string, dir: string, out: string;
beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), "cap-relhash-"));
  dir = join(work, "rel");
  cpSync(FIX, dir, { recursive: true });
  out = join(work, "release-hashes.json");
  writeFileSync(out, EMPTY);
});
afterEach(() => rmSync(work, { recursive: true, force: true }));
const quiet = () => {};

describe("release-hashes.mjs (#3502)", () => {
  it("a signed release goes in, and the release build's check then passes", () => {
    addRelease({ dir, tag: "v0.40.0", out, log: quiet });
    const j = JSON.parse(readFileSync(out, "utf8"));
    expect(j.releases.map((r: { tag: string }) => r.tag)).toEqual(["v0.40.0"]);
    expect(j.releases[0].lists).toHaveLength(2);
    expect(assertReleaseLists(j)).toBe(1);
  });
  it("a list changed after signing: refused, the json is left as it was", () => {
    const f = join(dir, "build.json");
    const l = JSON.parse(readFileSync(f, "utf8"));
    l["app.js"] = "0".repeat(64);
    writeFileSync(f, JSON.stringify(l));
    expect(() => addRelease({ dir, tag: "v0.40.0", out, log: quiet })).toThrow();
    expect(readFileSync(out, "utf8")).toBe(EMPTY);
  });
  it("the hosted list fails while the open one verifies: nothing goes in", () => {
    writeFileSync(join(dir, "build-hosted.json.sigstore.json"), readFileSync(join(dir, "build.json.sigstore.json")));
    expect(() => addRelease({ dir, tag: "v0.40.0", out, log: quiet })).toThrow();
    expect(readFileSync(out, "utf8")).toBe(EMPTY);
  });
  it("signed for another tag: refused", () => {
    expect(() => addRelease({ dir, tag: "v0.41.0", out, log: quiet })).toThrow(/not v0\.41\.0/);
    expect(readFileSync(out, "utf8")).toBe(EMPTY);
  });
  it("signed by another repository's workflow: refused", () => {
    expect(() => addRelease({ dir, tag: "v0.40.0", repo: "someone/else", out, log: quiet })).toThrow();
    expect(readFileSync(out, "utf8")).toBe(EMPTY);
  });
  it("a trusted root without Sigstore's keys: refused", () => {
    writeFileSync(join(dir, "trusted_root.json"), JSON.stringify({ tlogs: [], certificateAuthorities: [] }));
    expect(() => addRelease({ dir, tag: "v0.40.0", out, log: quiet })).toThrow();
    expect(readFileSync(out, "utf8")).toBe(EMPTY);
  });
});
