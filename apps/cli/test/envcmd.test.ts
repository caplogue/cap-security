import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { CapClient, ItemBody, VaultItem } from "@cap/core";
import { injectCommand, runCommand, runEnvironment, type EnvDeps } from "../src/envcmd.ts";

const items = [
  { vault_id: "pv", id: "e1", revision: 1, body: { title: "Prod API", kind: "env", env_vars: 'TOKEN=t0k\nDB_PASS=cap://GitHub/password\nMULTI="a b\\nc"' } },
  { vault_id: "pv", id: "g1", revision: 1, body: { title: "GitHub", username: "alice", password: "pw!" } },
  { vault_id: "pv", id: "n1", revision: 1, body: { title: "Note", kind: "note", notes: "x" } },
] as unknown as VaultItem<ItemBody>[];

let locked = 0;
const deps: EnvDeps = {
  unlocked: async () => ({ client: { personalVaultId: "pv", lock: () => void locked++ } as unknown as CapClient }),
  liveItems: async () => items,
  usage: "usage",
};

afterEach(() => {
  delete process.env.CAP_TEST_REF;
});

describe("cap run", () => {
  it("builds the environment: items, followed references, cap:// values, without our own password", async () => {
    const { env, names } = await runEnvironment({ PATH: "p", CAP_PASSWORD: "master", OTHER: "cap://GitHub/username" }, ["Prod API"], items, "pv");
    expect(env).toEqual({ PATH: "p", OTHER: "alice", TOKEN: "t0k", DB_PASS: "pw!", MULTI: "a b\nc" });
    expect(names).toEqual(["TOKEN", "DB_PASS", "MULTI", "OTHER"]);
    await expect(runEnvironment({}, ["Note"], items, "pv")).rejects.toThrow(/not an environment variables item/);
    await expect(runEnvironment({ X: "cap://Nope/x" }, [], items, "pv")).rejects.toThrow(/no item/);
  });

  it("starts the program with the variables and returns its exit code", async () => {
    process.env.CAP_TEST_REF = "cap://GitHub/password";
    const check =
      "const e=process.env;process.exit(e.TOKEN==='t0k'&&e.DB_PASS==='pw!'&&e.MULTI==='a b\\nc'&&e.CAP_TEST_REF==='pw!'&&!e.CAP_PASSWORD&&process.argv[1]==='a b'?7:3)";
    const before = locked;
    process.env.CAP_PASSWORD = "master";
    try {
      expect(await runCommand(["--env", "Prod API", "--", process.execPath, "-e", check, "a b"], deps)).toBe(7);
    } finally {
      delete process.env.CAP_PASSWORD;
    }
    expect(locked).toBe(before + 1); // the vault is locked before the program starts
  });

  it("refuses a missing command or an unknown option", async () => {
    await expect(runCommand(["--env", "Prod API"], deps)).rejects.toThrow(/usage/);
    await expect(runCommand(["--nope", "--", "x"], deps)).rejects.toThrow(/unknown option/);
  });
});

describe("cap inject", () => {
  it("writes the filled template only to a new file, readable by the owner", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cap-inject-"));
    const tpl = join(dir, "config.tpl");
    const out = join(dir, "config.yml");
    writeFileSync(tpl, "user: {{ cap://GitHub/username }}\npass: {{cap://GitHub/password}}\ntoken: {{ cap://Prod%20API/TOKEN }}\n");
    await injectCommand([tpl], { out }, deps);
    expect(readFileSync(out, "utf8")).toBe("user: alice\npass: pw!\ntoken: t0k\n");
    if (process.platform !== "win32") expect(statSync(out).mode & 0o777).toBe(0o600);
    await expect(injectCommand([tpl], { out }, deps)).rejects.toThrow(/EEXIST/);
    await injectCommand([tpl], { out, force: true }, deps);
    writeFileSync(tpl, "{{ cap://GitHub/nope }}");
    await expect(injectCommand([tpl], { out, force: true }, deps)).rejects.toThrow(/no field/);
    expect(readFileSync(out, "utf8")).toBe("user: alice\npass: pw!\ntoken: t0k\n"); // nothing half-written
  });
});
