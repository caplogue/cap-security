// 監査 T-10 in the command line: the verified manifest seqs survive from one
// `cap` to the next, and a rollback is printed as a warning the user can act on.
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { RollbackDetected } from "@cap/core";
import { fileManifestSeqs } from "../src/manifests.ts";
import { ROLLBACK_TEXT, describeError } from "../src/errors.ts";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "cap-ms-"));
  dirs.push(d);
  return join(d, ".cap");
};

describe("~/.cap/manifests.json", () => {
  it("keeps the seq per server and vault across commands, never lowers it, and is private", async () => {
    const dir = tmp();
    const a = fileManifestSeqs(dir, "https://a.example");
    expect(await a.get("v1")).toBeNull();
    await a.set("v1", 5);
    // the next command reads the file again
    expect(await fileManifestSeqs(dir, "https://a.example").get("v1")).toBe(5);
    expect(await fileManifestSeqs(dir, "https://b.example").get("v1")).toBeNull();
    await a.set("v1", 3);
    expect(await a.get("v1")).toBe(5);
    if (process.platform !== "win32") expect(statSync(join(dir, "manifests.json")).mode & 0o077).toBe(0);
    expect(JSON.parse(readFileSync(join(dir, "manifests.json"), "utf8"))).toEqual({ "https://a.example|v1": 5 });
    await a.remove("v1");
    expect(await a.get("v1")).toBeNull();
  });

  it("a broken file reads as empty", async () => {
    const dir = tmp();
    const s = fileManifestSeqs(dir, "https://a.example");
    await s.set("v1", 2);
    const { writeFileSync } = await import("node:fs");
    writeFileSync(join(dir, "manifests.json"), "{not json");
    expect(await s.get("v1")).toBeNull();
  });
});

describe("cap prints a rollback as a warning", () => {
  it("names what happened, what to do, the vault and the check", () => {
    const line = describeError(new RollbackDetected("acct_x", "seq"));
    expect(line.startsWith(ROLLBACK_TEXT)).toBe(true);
    expect(line).toMatch(/^WARNING: the server returned an older state/);
    expect(line).toMatch(/Writing is stopped/);
    expect(line).toMatch(/tell the server's operator/);
    expect(line).toContain("vault acct_x");
    expect(line).toContain("check: seq");
  });
});
