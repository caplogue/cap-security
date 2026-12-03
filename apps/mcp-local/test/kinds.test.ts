// Card and address items: what an AI tool may see of them.
import { describe, expect, it } from "vitest";
import { SECRET_FIELDS, metaOf } from "../src/vault.ts";

const card = {
  vault_id: "pv", id: "c", revision: 1, deleted: false, updated_at: 1,
  body: { title: "Main card", kind: "card" as const, card_holder: "Alice", card_number: "4242424242424242", card_cvc: "123", card_expiry: "12/29" },
};

describe("item kinds in the local MCP", () => {
  it("metadata names the kind and never carries the card number or CVC", () => {
    const m = metaOf(card);
    expect(m.kind).toBe("card");
    expect(m.summary).toBe("Visa •••• 4242 12/29");
    const s = JSON.stringify(m);
    expect(s).not.toContain("4242424242424242");
    expect(s).not.toContain('"123"');
  });
  it("card number and CVC are scrubbed like passwords", () => {
    expect(SECRET_FIELDS).toEqual(expect.arrayContaining(["card_number", "card_cvc"]));
  });
});
