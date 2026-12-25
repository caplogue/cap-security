// #3355: the vault page's unlock times go into passkey.log as one line, and only a line of that form.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { appendLogLine, unlockLine, UNLOCK_LINE_MAX } from "../src/timinglog.mjs";

// what apps/web/src/ui/timing.ts timingLine() makes (as test/timing.mjs in apps/web sees it in a real browser)
const LINE = "unlock signin total=618 prelogin=24 kdf=378 login=52 vaults=109 rotate=0 sync=43 decrypt=0 render=1 rt=6 nvaults=1 nitems=100 place=local-NRT";

describe("unlockLine (#3355)", () => {
  it("takes the page's line as it is", () => {
    expect(unlockLine(LINE)).toBe(LINE);
    expect(unlockLine("unlock unlock total=627 prelogin=27 kdf=456 account=32 renew=35 vaults=32 rotate=0 sync=38 rt=5")).not.toBeNull();
    expect(unlockLine("unlock passkey total=900 login=40 second_wait=3000 second=20 vaults=30 rt=3 place=remote-HKG")).not.toBeNull();
  });
  it("drops anything that could carry an email, an id, a URL or another line", () => {
    for (const bad of [
      `${LINE} email=a@b.example`,
      `${LINE} url=https://vault.example`,
      LINE.replace("place=local-NRT", "place=local-NRT a@b.example"),
      LINE.replace("kdf=378", "kdf=0f3a9c2e-1d2b"),
      `${LINE}\nunlock signin total=1`,
      "unlock nowhere total=1",
      "start app.js",
      "unlock signin",
      `unlock signin total=1${" a=1".repeat(200)}`,
      42,
      null,
    ])
      expect(unlockLine(bad)).toBeNull();
    expect(UNLOCK_LINE_MAX).toBeLessThanOrEqual(400);
  });
});

describe("appendLogLine (#3355)", () => {
  it("one unlock writes one line into passkey.log", () => {
    const f = join(mkdtempSync(join(tmpdir(), "cap-tl-")), "passkey.log");
    writeFileSync(f, "2026-12-25T00:00:00.000Z start app.js 120ms\n");
    appendLogLine(f, unlockLine(LINE), 256 * 1024, new Date("2026-12-25T01:02:03.000Z"));
    const lines = readFileSync(f, "utf8").trim().split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[1]).toBe(`2026-12-25T01:02:03.000Z ${LINE}`);
    expect(lines.filter((l) => / unlock /.test(l))).toHaveLength(1);
  });
  it("a log over the cap starts again", () => {
    const f = join(mkdtempSync(join(tmpdir(), "cap-tl-")), "passkey.log");
    writeFileSync(f, "x".repeat(2000));
    appendLogLine(f, LINE, 1000);
    expect(readFileSync(f, "utf8").trim().split("\n")).toHaveLength(1);
  });
  it("never throws (a folder that is not there)", () => {
    expect(() => appendLogLine(join(tmpdir(), "no-such-dir-3355", "x", "passkey.log"), LINE)).not.toThrow();
  });
});
