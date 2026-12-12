// #1668: the WebAuthn Signal API applied to a site passkey kept in an item: mark, rename, never delete.
import { describe, expect, it } from "vitest";
import { applyPasskeySignal, passkeyView } from "../src/passkeyitem.ts";
import type { ItemBody } from "../src/client.ts";

const pk = { credentialId: "Y3JlZA", rpId: "example.com", userHandle: "dXNlcg", userName: "bob@example.com", userDisplayName: "Bob", privateKey: "KEY", alg: -7, created_at: 1 };
const body = (over: Record<string, unknown> = {}): ItemBody => ({ title: "Example", username: "bob", password: "pw", passkey: { ...pk, ...over } });
const NOW = 1_800_000_000_000;

describe("Signal API on an item's passkey (#1668)", () => {
  it("signalUnknownCredential marks that credential only; the passkey, key and password stay", () => {
    const b = applyPasskeySignal(body(), { kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" }, NOW)!;
    expect(passkeyView(b)?.unknown_at).toBe(NOW);
    expect((b.passkey as { privateKey: string }).privateKey).toBe("KEY");
    expect(b).toMatchObject({ title: "Example", username: "bob", password: "pw" });
    expect(applyPasskeySignal(body(), { kind: "unknown", rpId: "example.com", credentialId: "b3RoZXI" }, NOW)).toBeNull();
    expect(applyPasskeySignal(b, { kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" }, NOW + 1)).toBeNull(); // already marked: unchanged
  });

  it("signalAllAcceptedCredentials marks the user's passkeys missing from the list and clears the mark of listed ones", () => {
    const marked = applyPasskeySignal(body(), { kind: "accepted", rpId: "example.com", userHandle: "dXNlcg", ids: ["b3RoZXI"] }, NOW)!;
    expect(passkeyView(marked)?.unknown_at).toBe(NOW);
    expect(applyPasskeySignal(body(), { kind: "accepted", rpId: "example.com", userHandle: "dXNlcg", ids: ["Y3JlZA"] }, NOW)).toBeNull();
    const back = applyPasskeySignal(marked, { kind: "accepted", rpId: "example.com", userHandle: "dXNlcg", ids: ["Y3JlZA"] }, NOW)!;
    expect(passkeyView(back)?.unknown_at).toBeNull();
    // another user of the same site is not concerned
    expect(applyPasskeySignal(body(), { kind: "accepted", rpId: "example.com", userHandle: "b3RoZXI", ids: [] }, NOW)).toBeNull();
  });

  it("signalCurrentUserDetails renames the passkey's user, not the item's own fields", () => {
    const b = applyPasskeySignal(body(), { kind: "user", rpId: "example.com", userHandle: "dXNlcg", name: "robert@example.com", displayName: "Robert" }, NOW)!;
    expect(passkeyView(b)).toMatchObject({ userName: "robert@example.com", userDisplayName: "Robert" });
    expect(b.username).toBe("bob");
    expect(b.title).toBe("Example");
    expect(applyPasskeySignal(b, { kind: "user", rpId: "example.com", userHandle: "dXNlcg", name: "robert@example.com", displayName: "Robert" }, NOW)).toBeNull();
  });

  it("a signal for another rpId changes nothing", () => {
    expect(applyPasskeySignal(body(), { kind: "unknown", rpId: "evil.example", credentialId: "Y3JlZA" }, NOW)).toBeNull();
    expect(applyPasskeySignal(body(), { kind: "accepted", rpId: "evil.example", userHandle: "dXNlcg", ids: [] }, NOW)).toBeNull();
    expect(applyPasskeySignal(body(), { kind: "user", rpId: "evil.example", userHandle: "dXNlcg", name: "x", displayName: "x" }, NOW)).toBeNull();
    expect(applyPasskeySignal({ title: "no passkey" }, { kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" }, NOW)).toBeNull();
  });
});
