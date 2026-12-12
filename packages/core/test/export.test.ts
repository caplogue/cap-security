import { describe, expect, it } from "vitest";
import { CSV_COLUMNS, type ExportItem, buildExport, exportCsv, exportEncrypted, exportJson, isEncryptedExport, readExport } from "../src/index.ts";

const items: ExportItem[] = [
  { vault_id: "v1", body: { title: "Example", username: "me@example.com", password: "p,a\"ss\nword", url: "https://example.com", notes: "line 1\nline 2", alias: "x@alias.example.com" } },
  { body: { title: "No password" } },
];

describe("export", () => {
  it("encrypted export round-trips with the export password and fails with any other", async () => {
    const text = await exportEncrypted(items, "export password, long enough");
    expect(isEncryptedExport(text)).toBe(true);
    expect(text).not.toContain("me@example.com");
    expect(text).not.toContain("Example");
    expect(await readExport(text, "export password, long enough")).toEqual(items);
    await expect(readExport(text, "another password")).rejects.toThrow("decryption failed");
    await expect(readExport(text)).rejects.toThrow("export password is needed");
  });

  it("refuses a file whose KDF parameters are out of range or whose data was changed", async () => {
    const env = JSON.parse(await exportEncrypted(items, "pw for export test"));
    await expect(readExport(JSON.stringify({ ...env, kdf: { m: 8, t: 1, p: 1 } }), "pw for export test")).rejects.toThrow(/KDF/);
    const d = env.data as string;
    const bad = { ...env, data: d.slice(0, -2) + (d.endsWith("A") ? "BA" : "AA") };
    await expect(readExport(JSON.stringify(bad), "pw for export test")).rejects.toThrow("decryption failed");
  });

  it("plain JSON round-trips without a password", async () => {
    const text = exportJson(items);
    expect(isEncryptedExport(text)).toBe(false);
    expect(await readExport(text)).toEqual(items);
    await expect(readExport('{"format":"something else"}')).rejects.toThrow("not a CAP SECURITY export");
    await expect(readExport('{"format":"cap-export","version":1,"encrypted":false,"items":[{"body":{}}]}')).rejects.toThrow("malformed");
  });

  it("CSV uses Bitwarden's columns and quotes commas, quotes and newlines", () => {
    const csv = exportCsv(items);
    const lines = csv.split("\r\n");
    expect(lines[0]).toBe(CSV_COLUMNS.join(","));
    expect(csv).toContain(',login,Example,"line 1\nline 2",alias: x@alias.example.com,,https://example.com,me@example.com,"p,a""ss\nword",');
    expect(lines.at(-2)).toBe(",,login,No password,,,,,,,");
  });

  it("CSV for a spreadsheet prefixes ' to values that would start a formula", async () => {
    const risky: ExportItem[] = [{ body: { title: "=SUM(1)", username: "+1", password: "-x", notes: "@a", url: "\tz", totp: "\rq" } }];
    const safe = exportCsv(risky, { spreadsheetSafe: true });
    expect(safe.split("\r\n")[1]).toBe(`,,login,'=SUM(1),'@a,,,'\tz,'+1,'-x,"'\rq"`);
    expect((await buildExport(risky, "csv", undefined, { spreadsheetSafe: true })).text).toBe(safe);
  });

  it("CSV leaves values unchanged when spreadsheetSafe is off", () => {
    const risky: ExportItem[] = [{ body: { title: "=SUM(1)", password: "-x" } }];
    expect(exportCsv(risky).split("\r\n")[1]).toBe(",,login,=SUM(1),,,,,,-x,");
    expect(exportCsv(risky, { spreadsheetSafe: false })).toBe(exportCsv(risky));
  });

  it("buildExport names the file by format", async () => {
    expect((await buildExport(items, "csv")).filename).toMatch(/^cap-export-\d{4}-\d{2}-\d{2}\.csv$/);
    expect((await buildExport(items, "json")).mime).toBe("application/json");
    await expect(buildExport(items, "encrypted")).rejects.toThrow("empty export password");
  });
});
