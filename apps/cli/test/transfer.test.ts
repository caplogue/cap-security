// #1670: cap export --format cxf and cap import of a Credential Exchange (CXF) file (the server-free parts).
import { readFileSync } from "node:fs";
import { buildExport, readImport } from "@cap/core";
import { describe, expect, it } from "vitest";
import { exportFormat, importReport, plaintextWarning } from "../src/transfer.ts";

const sample = () => readFileSync(new URL("../../../packages/core/test/vectors/cxf-sample.json", import.meta.url));

describe("cap export / import with CXF (#1670)", () => {
  it("--format takes cxf; it is a clear export whose warning names the passkeys' private keys", () => {
    expect(exportFormat(undefined)).toBe("encrypted");
    expect(exportFormat("cxf")).toBe("cxf");
    expect(() => exportFormat("1pux")).toThrow(/encrypted, json, csv or cxf/);
    expect(plaintextWarning("encrypted")).toBeNull();
    expect(plaintextWarning("cxf")).toMatch(/passkey's private key/);
    expect(plaintextWarning("csv")).not.toMatch(/passkey/);
  });

  it("cap import reads a CXF file (bytes, as read from disk) and reports passkeys and what was left out", async () => {
    const r = await readImport(new Uint8Array(sample()));
    expect(r.source).toBe("cxf");
    const out = importReport(r, { added: r.items.length, replaced: 0, duplicates: 0 }, "skip");
    expect(out).toMatch(/^Credential Exchange \(CXF\): 4 added/);
    expect(out).toContain("1 item in the file carried a passkey.");
    expect(out).toMatch(/left out: item 2 \(Ed site\): .*ES256/);
    expect(out).toMatch(/not imported: item 5 \(Only a card\)/);
  });

  it("what cap export --format cxf writes, cap import reads back", async () => {
    const r = await readImport(new Uint8Array(sample()));
    const out = await buildExport(r.items, exportFormat("cxf"));
    const back = await readImport(out.text);
    expect(back.items.map((i) => i.body.title)).toEqual(r.items.map((i) => i.body.title));
    expect(back.items.filter((i) => i.body.passkey)).toHaveLength(1);
  });
});
