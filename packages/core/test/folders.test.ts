// v0.32: folders kept in the encrypted item body.
import { describe, expect, it } from "vitest";
import { FOLDER_MAX, cleanFolder, exportCsv, folderNames, folderOf, readImport, withFolder } from "../src/index.ts";

describe("folders", () => {
  it("names are trimmed, spaces folded, length capped; empty means none", () => {
    expect(cleanFolder("  Work   stuff \n")).toBe("Work stuff");
    expect(cleanFolder(42)).toBe("");
    expect(cleanFolder("x".repeat(FOLDER_MAX + 20))).toHaveLength(FOLDER_MAX);
    expect(withFolder({ title: "a" }, " Bank ")).toEqual({ title: "a", folder: "Bank" });
    expect(withFolder({ title: "a", folder: "Bank" }, "  ")).toEqual({ title: "a" });
    expect(folderOf({ title: "a", folder: 3 as never })).toBe("");
  });

  it("folderNames: distinct ignoring case, sorted with numbers in order", () => {
    const names = folderNames([{ title: "1", folder: "work" }, { title: "2", folder: "Work" }, { title: "3", folder: "Item 10" }, { title: "4", folder: "Item 2" }, { title: "5" }, null]);
    expect(names).toEqual(["Item 2", "Item 10", "work"]);
  });

  it("CSV export writes folder and favorite, and they come back on import", async () => {
    const csv = exportCsv([{ body: { title: "Shop", url: "https://shop.example", username: "u", password: "p", folder: "Personal", favorite: true } }]);
    expect(csv.split("\r\n")[1]!.startsWith("Personal,1,login,Shop,")).toBe(true);
    expect(csv).not.toContain("folder: Personal");
    const back = await readImport(csv);
    expect(back.items[0]!.body).toMatchObject({ title: "Shop", folder: "Personal", favorite: true });
  });

  it("Bitwarden JSON: favorite and folder come along on every kind", async () => {
    const j = {
      encrypted: false,
      folders: [{ id: "f", name: "Money" }],
      items: [
        { type: 3, name: "Card", folderId: "f", favorite: true, card: { number: "4111111111111111" } },
        { type: 2, name: "Note", folderId: "missing", notes: "x", secureNote: { type: 0 } },
      ],
    };
    const r = await readImport(JSON.stringify(j));
    expect(r.items[0]!.body).toMatchObject({ folder: "Money", favorite: true, kind: "card" });
    expect(r.items[1]!.body.folder).toBeUndefined();
  });
});
