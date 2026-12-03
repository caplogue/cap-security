import { describe, expect, it } from "vitest";
import { ITEM_KINDS, KIND_FIELDS, cardBrand, cardExpiryError, itemKind, itemSummary, luhnValid, maskCardNumber, normCardNumber, SECRET_BODY_FIELDS } from "../src/kinds.ts";
import { exportCsv } from "../src/export.ts";

describe("item kinds", () => {
  it("old items without a kind are logins", () => {
    expect(itemKind({ title: "x" })).toBe("login");
    expect(itemKind({ title: "x", kind: "card" })).toBe("card");
    expect(itemKind({ title: "x", kind: "weird" })).toBe("login");
    expect(ITEM_KINDS.map((k) => k.value)).toEqual(["login", "card", "address", "note", "ssh", "env"]);
  });
  it("each non-login kind lists its own fields, none clash with login fields", () => {
    const login = new Set(["title", "username", "password", "url", "notes", "totp"]);
    for (const k of ["card", "address"] as const) {
      expect(KIND_FIELDS[k].length).toBeGreaterThan(2);
      for (const f of KIND_FIELDS[k]) expect(login.has(f.key)).toBe(false);
    }
    expect(KIND_FIELDS.note).toEqual([]);
  });
  it("card number: normalise, Luhn, brand, mask", () => {
    expect(normCardNumber(" 4242 4242-4242 4242 ")).toBe("4242424242424242");
    expect(luhnValid("4242 4242 4242 4242")).toBe(true);
    expect(luhnValid("4242 4242 4242 4241")).toBe(false);
    expect(luhnValid("1234")).toBe(false);
    expect(cardBrand("4242424242424242")).toBe("Visa");
    expect(cardBrand("5555555555554444")).toBe("Mastercard");
    expect(cardBrand("378282246310005")).toBe("American Express");
    expect(cardBrand("3530111333300000")).toBe("JCB");
    expect(cardBrand("6011111111111117")).toBe("Discover");
    expect(cardBrand("9999")).toBe("");
    expect(maskCardNumber("4242 4242 4242 4242")).toBe("•••• 4242");
    expect(maskCardNumber("")).toBe("");
  });
  it("expiry MM/YY", () => {
    expect(cardExpiryError("12/29")).toBeNull();
    expect(cardExpiryError("1/29")).toBeNull();
    expect(cardExpiryError("")).toBeNull();
    expect(cardExpiryError("13/29")).not.toBeNull();
    expect(cardExpiryError("2029-12")).not.toBeNull();
  });
  it("summary never shows a full card number, a CVC or a note's text", () => {
    const card = { title: "Main card", kind: "card", card_holder: "Alice Example", card_number: "4242424242424242", card_cvc: "123", card_expiry: "12/29" };
    const s = itemSummary(card);
    expect(s).toContain("Visa");
    expect(s).toContain("•••• 4242");
    expect(s).not.toContain("4242424242424242");
    expect(s).not.toContain("123");
    expect(itemSummary({ title: "Home", kind: "address", city: "Kyoto", country: "Japan", address1: "1-2-3 Secret St" })).toBe("Kyoto, Japan");
    expect(itemSummary({ title: "Wifi", kind: "note", notes: "the password is hunter2" })).toBe("Secure note");
    expect(itemSummary({ title: "Site", username: "bob", url: "https://example.com/login" })).toBe("bob");
  });
  it("card number and CVC are secret body fields", () => {
    expect(SECRET_BODY_FIELDS).toEqual(expect.arrayContaining(["password", "notes", "totp", "card_number", "card_cvc"]));
  });
  it("CSV export: secure notes use Bitwarden's note type, card fields go to the fields column", () => {
    const csv = exportCsv([
      { body: { title: "Wifi", kind: "note", notes: "n" } },
      { body: { title: "Card", kind: "card", card_number: "4242424242424242" } },
    ]);
    const [, note, card] = csv.trim().split("\r\n");
    expect(note!.split(",")[2]).toBe("note");
    expect(card).toContain("card_number: 4242424242424242");
  });
});
