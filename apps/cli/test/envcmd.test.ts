import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CapClient, ItemBody, VaultItem } from "@cap/core";
import { envCommand, injectCommand, runCommand, runEnvironment, windowsLaunch, type EnvDeps } from "../src/envcmd.ts";
import { secretArg, secretOption, type SecretIo } from "../src/secretarg.ts";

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
  delete process.env.TEST_REF_T33;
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
    process.env.TEST_REF_T33 = "cap://GitHub/password";
    const check =
      "const e=process.env;process.exit(e.TOKEN==='t0k'&&e.DB_PASS==='pw!'&&e.MULTI==='a b\\nc'&&e.TEST_REF_T33==='pw!'&&!e.CAP_PASSWORD&&!e.CAP_DEVICE_KEY&&process.argv[1]==='a b'?7:3)";
    const before = locked;
    process.env.CAP_PASSWORD = "master";
    process.env.CAP_DEVICE_KEY = "dk";
    try {
      expect(await runCommand(["--env", "Prod API", "--", process.execPath, "-e", check, "a b"], deps)).toBe(7);
    } finally {
      delete process.env.CAP_PASSWORD;
      delete process.env.CAP_DEVICE_KEY;
    }
    expect(locked).toBe(before + 1); // the vault is locked before the program starts
  });

  it("passes no CAP_ variable on (監査 T-33)", async () => {
    const base = { PATH: "p", CAP_PASSWORD: "m", CAP_EXPORT_PASSWORD: "e", CAP_DEVICE_KEY: "dk", CAP_SSO_CODE: "sso", CAP_SERVER: "s", cap_tor: "1", CAPTAIN: "kept" };
    const { env } = await runEnvironment(base, [], items, "pv");
    expect(env).toEqual({ PATH: "p", CAPTAIN: "kept" });
    expect(env.CAP_DEVICE_KEY).toBeUndefined();
    expect(env.CAP_SSO_CODE).toBeUndefined();
  });

  it("never starts the program through a shell (監査 T-33)", () => {
    const src = readFileSync(new URL("../src/envcmd.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/shell\s*:\s*true/);
    expect(src).not.toMatch(/spawn\([^)]*\bshell\b/);
  });

  it("on Windows, a .cmd goes through cmd.exe with every part quoted; cmd's special characters are refused", () => {
    const files = new Set(["c:\\node\\npm.cmd", "c:\\node\\node.exe"]);
    const host = { platform: "win32" as const, isFile: (p: string) => files.has(p.toLowerCase()) };
    const env = { Path: "C:\\node", PATHEXT: ".COM;.EXE;.BAT;.CMD", ComSpec: "C:\\Windows\\system32\\cmd.exe" };
    const npm = windowsLaunch("npm", ["run", "build x"], env, host);
    expect(npm.file).toBe("C:\\Windows\\system32\\cmd.exe");
    expect(npm.verbatim).toBe(true);
    expect(npm.args.slice(0, 3)).toEqual(["/d", "/s", "/c"]);
    expect(npm.args[3]).toMatch(/^""C:.node.npm\.cmd" "run" "build x""$/i);
    for (const bad of ["a&b", "a|b", "<x", ">x", "^", "%PATH%", 'a"b']) expect(() => windowsLaunch("npm", [bad], env, host)).toThrow(/batch file/);
    expect(windowsLaunch("node", ["a&b"], env, host)).toEqual({ file: "node", args: ["a&b"], verbatim: false });
    expect(windowsLaunch("npm", ["a&b"], env, { ...host, platform: "linux" })).toEqual({ file: "npm", args: ["a&b"], verbatim: false });
  });

  it("refuses a missing command or an unknown option", async () => {
    await expect(runCommand(["--env", "Prod API"], deps)).rejects.toThrow(/usage/);
    await expect(runCommand(["--nope", "--", "x"], deps)).rejects.toThrow(/unknown option/);
  });
});

describe("cap env --names", () => {
  it("lists title and variable name of every env item, never a value (#2409)", async () => {
    const out: string[] = [];
    const spy = vi.spyOn(process.stdout, "write").mockImplementation((c: string | Uint8Array) => (out.push(String(c)), true));
    try {
      await envCommand([], { names: true }, deps);
      await envCommand(["nothing"], { names: true }, deps);
    } finally {
      spy.mockRestore();
    }
    expect(out.join("")).toBe("Prod API\tTOKEN\nProd API\tDB_PASS\nProd API\tMULTI\n");
    expect(out.join("")).not.toMatch(/t0k|pw!/);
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

describe("secrets never from the command line (監査 T-33)", () => {
  const io = (typed: string, piped = ""): SecretIo & { asked: string[] } => {
    const asked: string[] = [];
    return { asked, askSecret: async (p) => (asked.push(p), typed), readStdin: () => piped };
  };

  it("cap add --password: a value is refused, alone asks, - reads standard input", async () => {
    await expect(secretOption("password", "hunter2", io("x"), "pw: ")).rejects.toThrow(/takes no value on the command line/);
    const t = io("typed");
    expect(await secretOption("password", true, t, "pw: ")).toBe("typed");
    expect(t.asked).toEqual(["pw: "]);
    expect(await secretOption("password", "-", io("x", "piped\n"), "pw: ")).toBe("piped");
    expect(await secretOption("password", undefined, io("x"), "pw: ")).toBeUndefined();
  });

  it("cap totp set: the URI as an argument is refused", async () => {
    await expect(secretArg("otpauth:// URI or setup key", "otpauth://totp/x?secret=JBSWY3DP", io("x"), "uri: ")).rejects.toThrow(/not taken from the command line/);
    expect(await secretArg("uri", undefined, io("JBSWY3DP"), "uri: ")).toBe("JBSWY3DP");
    expect(await secretArg("uri", "-", io("x", "JBSWY3DP\r\n"), "uri: ")).toBe("JBSWY3DP");
  });

  it("cap env set NAME=value is refused; NAME asks the value", async () => {
    const put: unknown[] = [];
    const client = { personalVaultId: "pv", lock: () => {}, putItem: async (...a: unknown[]) => void put.push(a) } as unknown as CapClient;
    const t = io("s3cret value");
    const d: EnvDeps = { ...deps, unlocked: async () => ({ client }), io: t };
    await expect(envCommand(["set", "Prod API", "TOKEN=abc"], {}, d)).rejects.toThrow(/names only/);
    expect(put).toEqual([]);
    await envCommand(["set", "Prod API", "NEWVAR"], {}, d);
    expect(t.asked).toEqual(["NEWVAR: "]);
    const body = (put[0] as [string, number, { env_vars: string }])[2];
    expect(body.env_vars).toMatch(/^NEWVAR=/m);
    expect(body.env_vars).toContain("s3cret value");
  });

  it("cap env set --vault ID makes the new item in that shared vault; an unknown vault is refused", async () => {
    const put: unknown[][] = [];
    const client = { personalVaultId: "pv", vaults: () => [{ id: "pv" }, { id: "shared1" }], lock: () => {}, putItem: async (...a: unknown[]) => void put.push(a) } as unknown as CapClient;
    const d: EnvDeps = { ...deps, unlocked: async () => ({ client }), io: io("v") };
    await envCommand(["set", "cloudflare", "token"], { vault: "shared1" }, d);
    expect(put[0]![3]).toBe("shared1");
    await expect(envCommand(["set", "other", "token"], { vault: "nope" }, d)).rejects.toThrow(/unknown vault/);
    expect(put.length).toBe(1);
  });

  it("cap env set --vault ID with a title that exists in another vault makes the copy in the named vault, not an update there", async () => {
    const put: unknown[][] = [];
    const client = { personalVaultId: "pv", vaults: () => [{ id: "pv" }, { id: "shared1" }], lock: () => {}, putItem: async (...a: unknown[]) => void put.push(a) } as unknown as CapClient;
    const d: EnvDeps = { ...deps, unlocked: async () => ({ client }), io: io("v") };
    await envCommand(["set", "Prod API", "NEWVAR"], { vault: "shared1" }, d);
    expect(put[0]![0]).not.toBe("e1"); // a new item, not the one in pv
    expect(put[0]![1]).toBe(0);
    expect(put[0]![3]).toBe("shared1");
    await envCommand(["set", "Prod API", "NEWVAR"], {}, d); // no --vault: the existing item is updated as before
    expect(put[1]![0]).toBe("e1");
  });
});

describe("cap inject --names and cap-all (#3878)", () => {
  const more = [
    ...items,
    { vault_id: "pv", id: "s1", revision: 1, body: { title: "staff-secrets--a.json", kind: "env", env_vars: 'CONTENT="{{ cap://GitHub/password }}"' } },
    { vault_id: "pv", id: "s2", revision: 1, body: { title: "staff-secrets--b", kind: "env", env_vars: "CONTENT=cap://GitHub/password" } },
    { vault_id: "pv", id: "s3", revision: 1, body: { title: "staff-secrets--c", kind: "env", env_vars: "OTHER=x" } },
  ] as unknown as VaultItem<ItemBody>[];
  const d: EnvDeps = { ...deps, liveItems: async () => more };
  const run = async (tpl: string, flags: Record<string, string | true>) => {
    const dir = mkdtempSync(join(tmpdir(), "cap-all-"));
    const f = join(dir, "t");
    writeFileSync(f, tpl);
    let out = "";
    const spy = vi.spyOn(process.stdout, "write").mockImplementation((c) => ((out += String(c)), true));
    try {
      await injectCommand([f], flags, d);
    } finally {
      spy.mockRestore();
    }
    return out;
  };

  it("one unlock gives the names list, then the filled template", async () => {
    const before = locked;
    const out = await run("M{{ cap-all://staff-secrets--/CONTENT }}M{{ cap://GitHub/username }}", { names: true });
    expect(locked).toBe(before + 1);
    const [names, body] = [out.slice(0, out.indexOf("\0\n")), out.slice(out.indexOf("\0\n") + 2)];
    expect(names.split("\n")).toContain("staff-secrets--c\tOTHER");
    expect(names).toContain("Prod API\tTOKEN");
    expect(names).not.toContain("t0k");
    const [, all, tok] = body.split("M");
    // a value holding "{{ cap://… }}" is not read again; a value that is a reference is followed once
    expect(JSON.parse(all!)).toEqual({ "staff-secrets--a.json": "{{ cap://GitHub/password }}", "staff-secrets--b": "pw!" });
    expect(tok).toBe("alice");
  });

  it("no match is {} and without --names nothing comes before the template", async () => {
    expect(await run("{{ cap-all://nope-/CONTENT }}", {})).toBe("{}");
  });
});
