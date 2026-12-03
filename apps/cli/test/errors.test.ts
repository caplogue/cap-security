// What `cap` prints when a command fails. A thrown value that is not an Error
// (a string, a number, null, a plain object from a library) used to print
// "cap: undefined", which tells the user nothing.
import { describe, expect, it } from "vitest";
import { ApiError } from "@cap/core";
import { describeError } from "../src/errors.ts";

describe("describeError", () => {
  it("names what was thrown when it is not an Error", () => {
    expect(describeError("server went away")).toBe("server went away");
    expect(describeError(42)).toBe("42");
    expect(describeError(null)).toBe("unknown error (null)");
    expect(describeError(undefined)).toBe("unknown error (undefined)");
    expect(describeError({ message: "from a library" })).toBe("from a library");
    expect(describeError({ code: "EPIPE" })).toBe('unknown error ({"code":"EPIPE"})');
    expect(describeError(new Error(""))).toBe("Error");
    for (const v of ["x", 1, null, undefined, {}, [], new Error(""), Object.create(null)]) expect(describeError(v)).not.toMatch(/undefined$|^$|\[object Object\]/);
  });

  it("keeps the hints for a wrong password and an expired session", () => {
    expect(describeError(new Error("decryption failed"))).toBe("wrong master password");
    const expired = new ApiError(401, "unauthorized");
    expect(describeError(expired)).toBe(`${expired.message} (session expired or wrong password? try \`cap login\`)`);
    const boom = new ApiError(500, "boom");
    expect(describeError(boom)).toBe(boom.message);
  });

  it("does not throw on values that refuse to be printed", () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(describeError(cyclic)).toBe("unknown error (object)");
    const hostile = { get message() { throw new Error("no"); } };
    expect(describeError(hostile)).toBe("unknown error (object)");
  });
});

describe("cap (the command)", () => {
  it("prints the reason, not 'undefined', when a command fails", async () => {
    const { spawnSync } = await import("node:child_process");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const home = mkdtempSync(join(tmpdir(), "cap-cli-"));
    try {
      // no saved session: the command must fail with a readable line
      const r = spawnSync(process.execPath, [join(import.meta.dirname, "..", "src", "cap.ts"), "ls"], {
        env: { ...process.env, HOME: home, USERPROFILE: home, CAP_SERVER: "" },
        encoding: "utf8",
      });
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(/^cap: \S/);
      expect(r.stderr).not.toMatch(/undefined|\[object Object\]/);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
