// 監査 T-59: a session key the command line keeps in the OS credential store (proof.ts).
import { describe, expect, it } from "vitest";
import { checkProof, makeProof, newStorableSessionKey, sessionKeyFromStore, sessionKeyToStore } from "../src/proof.ts";

describe("storable session key", () => {
  it("round-trips through text; the loaded private key signs proofs the public key accepts and cannot be exported", async () => {
    const { keys, jwk } = await newStorableSessionKey();
    const text = await sessionKeyToStore(keys);
    const back = await sessionKeyFromStore(text);
    expect(back).not.toBeNull();
    expect(back!.privateKey.extractable).toBe(false);
    const url = "https://vault.example.test/api/sync?since=3";
    const p = await makeProof(back!.privateKey, "GET", url, null);
    expect(await checkProof(jwk, p, "GET", "/api/sync?since=3", null)).toBe("ok");
    await expect(crypto.subtle.exportKey("jwk", back!.privateKey)).rejects.toThrow();
  });

  it("refuses malformed text and a key that is not exportable", async () => {
    expect(await sessionKeyFromStore(null)).toBeNull();
    expect(await sessionKeyFromStore("{}")).toBeNull();
    expect(await sessionKeyFromStore('{"kty":"EC","crv":"P-256","x":"' + "A".repeat(43) + '","y":"' + "A".repeat(43) + '"}')).toBeNull();
    const { newSessionKey } = await import("../src/proof.ts");
    await expect(sessionKeyToStore((await newSessionKey()).keys)).rejects.toThrow();
  });
});
