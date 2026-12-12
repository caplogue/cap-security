// #1665: after signing with a stored passkey the extension writes when it was last used.
import { describe, expect, it } from "vitest";
import { type ItemBody, type VaultItem, passkeyView } from "@cap/core";
import { recordPasskeyUse } from "../src/passkey-use.ts";

const pk = { credentialId: "c", rpId: "example.com", userHandle: "h", userName: "bob", userDisplayName: "Bob", privateKey: "k", alg: -7, created_at: 1 };
const item = (body: ItemBody): VaultItem => ({ vault_id: "v", id: "i", revision: 3, deleted: false, updated_at: 1, body });

describe("recording a passkey's use", () => {
  it("saves the item with last_used_at and the next revision", async () => {
    const calls: unknown[][] = [];
    const c = { putItem: async (...a: unknown[]) => (calls.push(a), 4) };
    const used = await recordPasskeyUse(c, item({ title: "Example", password: "pw", passkey: pk }), 1_800_000_000_000);
    expect(used?.revision).toBe(4);
    expect(passkeyView(used!.body as ItemBody)?.last_used_at).toBe(1_800_000_000_000);
    expect(calls).toHaveLength(1);
    const [id, rev, body, vault] = calls[0] as [string, number, ItemBody, string];
    expect([id, rev, vault]).toEqual(["i", 3, "v"]);
    expect(passkeyView(body)?.last_used_at).toBe(1_800_000_000_000);
    expect(body.password).toBe("pw");
  });

  it("a write that fails is swallowed (the signature was already returned)", async () => {
    const c = { putItem: async () => { throw new Error("read only"); } };
    await expect(recordPasskeyUse(c, item({ title: "x", passkey: pk }))).resolves.toBeNull();
  });

  it("writes nothing for an item without a passkey", async () => {
    let n = 0;
    const c = { putItem: async () => (n++, 1) };
    expect(await recordPasskeyUse(c, item({ title: "x" }))).toBeNull();
    expect(n).toBe(0);
  });
});
