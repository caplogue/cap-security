import { describe, expect, it } from "vitest";
import { editEnvText, EnvTextError, envSummary, findRefItem, formatEnvText, injectCapRefs, parseAssignment, parseCapRef, parseEnvText, resolveCapRef } from "../src/envvars.ts";
import { itemKind, itemSummary } from "../src/kinds.ts";

describe(".env text", () => {
  it("reads comments, export, quotes, escapes and multi-line values", () => {
    const text = [
      "﻿# a comment",
      "",
      "API_KEY=abc123",
      "export DB_URL = postgres://u:p@h/db  # trailing comment",
      "SINGLE='a \\n b # not a comment'",
      'DOUBLE="line1\\nline2 \\"q\\""',
      'PEM="-----BEGIN-----',
      "body",
      '-----END-----"',
      "EMPTY=",
      "API_KEY=again",
    ].join("\r\n");
    expect(parseEnvText(text)).toEqual([
      { key: "DB_URL", value: "postgres://u:p@h/db" },
      { key: "SINGLE", value: "a \\n b # not a comment" },
      { key: "DOUBLE", value: 'line1\nline2 "q"' },
      { key: "PEM", value: "-----BEGIN-----\nbody\n-----END-----" },
      { key: "EMPTY", value: "" },
      { key: "API_KEY", value: "again" },
    ]);
  });
  it("reports the line of a mistake", () => {
    expect(() => parseEnvText("A=1\nnot a pair")).toThrow(EnvTextError);
    expect(() => parseEnvText("A=1\nnot a pair")).toThrow(/line 2/);
    expect(() => parseEnvText("1BAD=x")).toThrow(/variable name/);
    expect(() => parseEnvText("A='open")).toThrow(/not closed/);
    expect(() => parseEnvText('A="open\nB=2')).toThrow(/not closed/);
    expect(() => parseEnvText("A='x' y")).toThrow(/after the closing quote/);
  });
  it("format reads back to the same variables", () => {
    const vars = [
      { key: "PLAIN", value: "abc-123_./:@" },
      { key: "SPACE", value: "a b" },
      { key: "HASH", value: "x #y" },
      { key: "QUOTES", value: `it's "q" \\ back` },
      { key: "LINES", value: "1\n2\r\n3\t4" },
      { key: "EMPTY", value: "" },
      { key: "UNI", value: "日本語 🔑" },
    ];
    expect(parseEnvText(formatEnvText(vars))).toEqual(vars);
  });
  it("edit sets, replaces and removes in place", () => {
    const t = editEnvText("A=1\nB=2\nC=3", [{ key: "B", value: "two words" }, { key: "D", value: "4" }], ["A"]);
    expect(parseEnvText(t)).toEqual([
      { key: "B", value: "two words" },
      { key: "C", value: "3" },
      { key: "D", value: "4" },
    ]);
  });
  it("NAME=value on the command line", () => {
    expect(parseAssignment("TOKEN=a=b")).toEqual({ key: "TOKEN", value: "a=b" });
    expect(() => parseAssignment("TOKEN")).toThrow();
    expect(() => parseAssignment("-x=1")).toThrow();
  });
});

describe("env items", () => {
  it("are a kind whose summary is the names, never the values", () => {
    const b = { title: "API", kind: "env", env_vars: "STRIPE_KEY=sk_live_secret\nDB=postgres://x" };
    expect(itemKind(b)).toBe("env");
    expect(itemSummary(b)).toBe("STRIPE_KEY, DB");
    expect(itemSummary(b)).not.toContain("secret");
    expect(envSummary("broken")).toBe("");
  });
});

describe("cap:// references", () => {
  const items = [
    { vault_id: "pv", id: "i1", body: { title: "Prod API", kind: "env" as const, env_vars: "TOKEN=t0k\nURL=https://x" } },
    { vault_id: "pv", id: "i2", body: { title: "GitHub", username: "alice", password: "pw", totp: "JBSWY3DPEHPK3PXP" } },
    { vault_id: "sv", id: "i3", body: { title: "Twin", password: "a" } },
    { vault_id: "sv", id: "i4", body: { title: "Twin", password: "b" } },
    { vault_id: "pv", id: "i5", body: { title: "Gone", password: "x" }, deleted: true },
  ];
  it("parse decodes the item and takes the last part as the field", () => {
    expect(parseCapRef("cap://Prod%20API/TOKEN")).toEqual({ item: "Prod API", field: "TOKEN" });
    expect(parseCapRef("cap://sv/i3/password")).toEqual({ item: "sv/i3", field: "password" });
    expect(() => parseCapRef("https://x/y")).toThrow();
    expect(() => parseCapRef("cap://%E0/x")).toThrow(/escape/);
  });
  it("finds by id, vault/id, title, title in any case", () => {
    expect(findRefItem(items, "i2", "pv").id).toBe("i2");
    expect(findRefItem(items, "sv/i4", "pv").id).toBe("i4");
    expect(findRefItem(items, "github", "pv").id).toBe("i2");
    expect(() => findRefItem(items, "Twin", "pv")).toThrow(/2 items/);
    expect(() => findRefItem(items, "Gone", "pv")).toThrow(/no item/);
  });
  it("resolves env variables, body fields and the current code", async () => {
    expect(await resolveCapRef(items, "cap://Prod%20API/TOKEN", "pv")).toBe("t0k");
    expect(await resolveCapRef(items, "cap://GitHub/password", "pv")).toBe("pw");
    expect(await resolveCapRef(items, "cap://i2/username", "pv")).toBe("alice");
    expect(await resolveCapRef(items, "cap://GitHub/otp", "pv", 59_000)).toBe("996554");
    await expect(resolveCapRef(items, "cap://GitHub/nope", "pv")).rejects.toThrow(/no field/);
    await expect(resolveCapRef(items, "cap://GitHub/kind", "pv")).rejects.toThrow(/no field/);
    await expect(resolveCapRef(items, "cap://Prod%20API/otp", "pv")).rejects.toThrow(/two-step/);
  });
  it("inject fills every reference or none", async () => {
    const r = (ref: string) => resolveCapRef(items, ref, "pv");
    expect(await injectCapRefs("a={{ cap://Prod%20API/TOKEN }}\nb={{cap://GitHub/username}}\nc={{cap://Prod%20API/TOKEN}}", r)).toBe("a=t0k\nb=alice\nc=t0k");
    await expect(injectCapRefs("{{cap://GitHub/password}} {{cap://Nope/x}}", r)).rejects.toThrow(/no item/);
    expect(await injectCapRefs("no refs {{ other }}", r)).toBe("no refs {{ other }}");
  });
});
