// #1628: which token a command signs in with. CAP_MACHINE_TOKEN always; ~/.cap/machine.json only for the
// commands that read (cap read, run, inject), with the token from the OS credential store.
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { machineToken, readMachine, removeMachine, writeMachine } from "../src/machine.ts";

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), "cap-mk-"));
  dirs.push(d);
  return join(d, ".cap");
};
const ID = "AAAAAAAAAAAAAAAAAAAAAA";
const VAULT = "BBBBBBBBBBBBBBBBBBBBBB";

describe("machine.json", () => {
  it("names a vault and a machine id only, privately, and turns the machine key on for reading commands", () => {
    const dir = tmp();
    const tokens = new Map([[ID, "capsa_x"]]);
    const t = (reading: boolean, env: NodeJS.ProcessEnv = {}) => machineToken({ dir, env, reading, tokens: () => ({ get: (id) => tokens.get(id) ?? null }) });
    expect(t(true)).toBeNull();
    writeMachine(dir, { vault: VAULT, machine: ID, name: "pc" });
    if (process.platform !== "win32") expect(statSync(join(dir, "machine.json")).mode & 0o077).toBe(0);
    expect(readMachine(dir)).toEqual({ vault: VAULT, machine: ID, name: "pc" });
    expect(t(true)).toBe("capsa_x");
    expect(t(false)).toBeNull(); // cap ls, add, … stay the person's
    expect(t(false, { CAP_MACHINE_TOKEN: " capsa_env " })).toBe("capsa_env");
    tokens.clear();
    expect(() => t(true)).toThrow(/not in the OS credential store/);
    removeMachine(dir);
    expect(t(true)).toBeNull();
  });

  it("a broken file is an error, not a silent fallback", async () => {
    const dir = tmp();
    writeMachine(dir, { vault: VAULT, machine: ID, name: "pc" });
    const { writeFileSync } = await import("node:fs");
    writeFileSync(join(dir, "machine.json"), "{");
    expect(() => readMachine(dir)).toThrow(/not readable/);
    writeFileSync(join(dir, "machine.json"), JSON.stringify({ vault: "x", machine: ID }));
    expect(() => readMachine(dir)).toThrow(/does not name/);
  });
});
