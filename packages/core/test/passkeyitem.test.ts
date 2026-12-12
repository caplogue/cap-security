import { describe, expect, it } from "vitest";
import { hasPasskey, passkeyUsed, passkeyView, withoutPasskey } from "../src/passkeyitem.ts";
import type { ItemBody } from "../src/client.ts";

const pk = { credentialId: "cred-SECRETID", rpId: "example.com", userHandle: "HANDLE", userName: "bob@example.com", userDisplayName: "Bob", privateKey: "PRIVATE-KEY-MATERIAL", alg: -7, created_at: 1_700_000_000_000 };
const body = (): ItemBody => ({ title: "Example", url: "https://example.com", username: "bob", password: "pw", passkey: { ...pk } });

describe("site passkeys in an item body", () => {
  it("knows which items hold one", () => {
    expect(hasPasskey(body())).toBe(true);
    expect(hasPasskey({ title: "x" })).toBe(false);
    expect(hasPasskey({ title: "x", passkey: { rpId: "a.com" } })).toBe(false);
    expect(hasPasskey(null)).toBe(false);
  });

  it("the view has the site, user and dates and never the key, credential id or user handle", () => {
    const v = passkeyView(body())!;
    expect(v).toEqual({ rpId: "example.com", userName: "bob@example.com", userDisplayName: "Bob", created_at: pk.created_at, last_used_at: null, unknown_at: null });
    const s = JSON.stringify(v);
    for (const secret of ["PRIVATE-KEY-MATERIAL", "cred-SECRETID", "HANDLE"]) expect(s).not.toContain(secret);
  });

  it("removing the passkey keeps the item and its password", () => {
    const b = withoutPasskey(body());
    expect(b.passkey).toBeUndefined();
    expect(b).toMatchObject({ title: "Example", username: "bob", password: "pw" });
  });

  it("a use sets last_used_at without changing the rest or the original body", () => {
    const b = body();
    const after = passkeyUsed(b, 1_800_000_000_000)!;
    expect(passkeyView(after)!.last_used_at).toBe(1_800_000_000_000);
    expect((after.passkey as typeof pk).privateKey).toBe(pk.privateKey);
    expect((b.passkey as Record<string, unknown>).last_used_at).toBeUndefined();
    expect(passkeyUsed({ title: "x" }, 1)).toBeNull();
  });
});
