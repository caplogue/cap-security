// #3395: the red "!" only after checking again; grey while checking; an old extension gets the update line.
import { describe, expect, it } from "vitest";
import { CODE_CHECKING, CODE_GRACE_MS, CODE_OLD, CODE_WARNING, codeView } from "../src/integrity.ts";
// @ts-expect-error a plain .mjs of the build scripts
import { assertReleaseLists } from "../scripts/release-check.mjs";

const T = 1_800_000_000_000;
const differs = { state: "differs" as const, files: ["app.js"] };
const unknown = { state: "unknown" as const, why: "GitHub answered 503" };

describe("codeView (#3395)", () => {
  it("the same code as a signed release: nothing", () => expect(codeView({ state: "match" }, null, T)).toEqual({ level: "ok", badge: "" }));
  it("(2) the lists cannot be read: grey, checking", () => {
    const v = codeView(unknown, null, T);
    expect([v.level, v.badge, v.line]).toEqual(["checking", "…", CODE_CHECKING]);
  });
  it("(2) differs, first seen 5 minutes ago: grey, not red", () => expect(codeView(differs, T - 5 * 60_000, T).badge).toBe("…"));
  it("(3) still differs after 30 minutes: red and the warning", () => {
    const v = codeView(differs, T - CODE_GRACE_MS, T);
    expect([v.level, v.badge, v.color, v.line]).toEqual(["danger", "!", "#b00012", CODE_WARNING]);
  });
  it("(1) differs but the browser's store has a newer extension: the update line, no red", () => {
    const v = codeView(differs, T - 2 * CODE_GRACE_MS, T, { store: true });
    expect([v.level, v.badge, v.line]).toEqual(["old", "", CODE_OLD]);
  });
  it("(4) the server saying a newer extension exists does not take the red away", () => {
    expect(codeView(differs, T - CODE_GRACE_MS, T, { serverNewer: true }).badge).toBe("!");
  });
});

describe("release build guard (#3395 (4))", () => {
  const h = "a".repeat(64);
  it("no release: refused", () => expect(() => assertReleaseLists({ releases: [] })).toThrow(/no signed release/));
  it("a release without hashes: refused", () => expect(() => assertReleaseLists({ releases: [{ tag: "v1.0.0", lists: [{ "index.html": "x" }] }] })).toThrow());
  it("one signed release: passes", () => expect(assertReleaseLists({ releases: [{ tag: "v1.0.0", lists: [{ "index.html": h, "app.js": h }] }] })).toBe(1));
});
