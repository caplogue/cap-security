// v0.35: the words of the tray menu, in every language the vault has.
import { readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LANGS, shortcutLabel, wordsFor } from "../src/words.mjs";

const locales = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web", "src", "i18n", "locales");

describe("tray words", () => {
  it("every language the vault has, with every word", () => {
    const vault = ["en", ...readdirSync(locales).map((f) => f.replace(/\.json$/, ""))];
    for (const l of vault) expect(LANGS).toContain(l);
    const keys = Object.keys(wordsFor("en")).sort();
    for (const l of LANGS) {
      const w = wordsFor(l);
      expect(Object.keys(w).sort()).toEqual(keys);
      for (const v of Object.values(w)) expect(String(v).trim()).not.toBe("");
      expect(w.shortcut).toContain("{key}");
    }
  });

  it("picks the language from the system locale, English otherwise", () => {
    expect(wordsFor("ja-JP").lock).toBe("いますぐロック");
    expect(wordsFor("ja").lock).toBe("いますぐロック");
    expect(wordsFor("en-US").lock).toBe("Lock now");
    expect(wordsFor("xx").lock).toBe("Lock now");
    expect(wordsFor("").lock).toBe("Lock now");
  });

  it("shortcut reads per platform", () => {
    expect(shortcutLabel("win32")).toBe("Ctrl+Alt+K");
    expect(shortcutLabel("darwin")).toBe("⌘⌥K");
  });
});
