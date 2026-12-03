import { describe, expect, it } from "vitest";
import {
  VAULT_LABEL,
  decryptItem,
  encryptItem,
  fromB64url,
  generateAccountKeyPair,
  newId,
  newVaultKey,
  openSealedKey,
  openVaultKey,
  publicKeyOf,
  sealKey,
  sealVaultKey,
  toB64url,
  unwrapPrivateKey,
  wrapPrivateKey,
} from "../src/index.ts";

describe("account key pair and sealed vault keys", () => {
  it("generates an X25519 pair whose public key can be recomputed from the private key", async () => {
    const kp = await generateAccountKeyPair();
    expect(kp.publicKey).toHaveLength(32);
    expect(toB64url(await publicKeyOf(kp.privateKey))).toBe(toB64url(kp.publicKey));
  });

  it("seals a vault key to a member and only that member, for that vault, opens it", async () => {
    const alice = await generateAccountKeyPair();
    const bob = await generateAccountKeyPair();
    const vaultId = newId();
    const aliceId = newId();
    const key = newVaultKey();
    const sealed = await sealVaultKey(alice.publicKey, key, vaultId, aliceId);
    expect(toB64url(await openVaultKey(alice.privateKey, sealed, vaultId, aliceId))).toBe(toB64url(key));
    // another private key, another vault, another member: all fail
    await expect(openVaultKey(bob.privateKey, sealed, vaultId, aliceId)).rejects.toThrow("decryption failed");
    await expect(openVaultKey(alice.privateKey, sealed, newId(), aliceId)).rejects.toThrow("decryption failed");
    await expect(openVaultKey(alice.privateKey, sealed, vaultId, newId())).rejects.toThrow("decryption failed");
    // two seals of the same key differ (fresh ephemeral key)
    expect(await sealVaultKey(alice.publicKey, key, vaultId, aliceId)).not.toBe(sealed);
  });

  it("rejects a tampered ephemeral key and a low-order public key", async () => {
    const kp = await generateAccountKeyPair();
    const sealed = await sealKey(kp.publicKey, newVaultKey(), "aad");
    const [epk, rest] = sealed.split(".");
    const e = fromB64url(epk!);
    e[0] ^= 1;
    await expect(openSealedKey(kp.privateKey, `${toB64url(e)}.${rest}`, "aad")).rejects.toThrow();
    // u = 0 is a low-order point: the shared secret would be all zeros
    await expect(sealKey(new Uint8Array(32), newVaultKey(), "aad")).rejects.toThrow();
    await expect(sealKey(new Uint8Array(31), newVaultKey(), "aad")).rejects.toThrow("32 bytes");
  });

  it("wraps the private key with the personal vault key, bound to the account", async () => {
    const vk = newVaultKey();
    const kp = await generateAccountKeyPair();
    const id = newId();
    const w = await wrapPrivateKey(vk, kp.privateKey, id);
    expect(toB64url(await unwrapPrivateKey(vk, w, id))).toBe(toB64url(kp.privateKey));
    await expect(unwrapPrivateKey(vk, w, newId())).rejects.toThrow("decryption failed");
    await expect(unwrapPrivateKey(newVaultKey(), w, id)).rejects.toThrow("decryption failed");
  });

  it("keeps the item format: an item written with the VK reads the same as a personal-vault item", async () => {
    // The personal vault key IS the VK and the item AAD names no vault, so
    // items from before v0.6 decrypt unchanged.
    const vk = newVaultKey();
    const id = newId();
    const enc = await encryptItem(vk, id, 1, { title: "old item" });
    expect(await decryptItem(vk, id, 1, enc)).toEqual({ title: "old item" });
    expect(VAULT_LABEL.vaultKeyAad("v", "a")).toBe("cap/v1/vault-key|v|a");
  });
});
