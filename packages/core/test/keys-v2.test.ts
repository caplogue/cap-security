// v2 seals, contact codes and fingerprints (docs/PQ_SHARING.md §2, §4 task 2).
import { describe, expect, it } from "vitest";
import {
  VAULT_LABEL,
  VAULT_LABEL_V2,
  contactCode,
  contactCodeV2,
  contactKeyHash,
  contactKeyMatches,
  generateAccountKeyPair,
  keyFingerprint,
  keyFingerprintV2,
  newId,
  newVaultKey,
  openEmergencyKeyAny,
  openEmergencyKeyV2,
  openSealedKey,
  openSealedKeyV2,
  openVaultKey,
  openVaultKeyAny,
  openVaultKeyV2,
  parseAnyContactCode,
  sealEmergencyKeyV2,
  sealKey,
  sealKeyV2,
  sealVaultKey,
  sealVaultKeyV2,
  sealVersion,
  toB64url,
  toHex,
  unwrapPrivateKey,
  unwrapPrivateKeyV2,
  wrapPrivateKeyV2,
  xwingKeyPair,
} from "../src/index.ts";

describe("v2 seal (X-Wing)", () => {
  it("seals a vault key to a member and only that member, for that vault, opens it", async () => {
    const alice = xwingKeyPair();
    const bob = xwingKeyPair();
    const vaultId = newId();
    const aliceId = newId();
    const svk = newVaultKey();
    const sealed = await sealVaultKeyV2(alice.publicKey, svk, vaultId, aliceId);
    expect(sealed.startsWith("x2.")).toBe(true);
    expect(sealVersion(sealed)).toBe(2);
    expect(sealed.length).toBeLessThan(1600); // ~1,500 chars (PQ_SHARING.md §2.1)
    expect(toHex(await openVaultKeyV2(alice.seed, sealed, vaultId, aliceId))).toBe(toHex(svk));
    await expect(openVaultKeyV2(bob.seed, sealed, vaultId, aliceId)).rejects.toThrow();
    await expect(openVaultKeyV2(alice.seed, sealed, newId(), aliceId)).rejects.toThrow();
    await expect(openVaultKeyV2(alice.seed, sealed, vaultId, newId())).rejects.toThrow();
  });

  it("seals afresh each time (new X-Wing ciphertext)", async () => {
    const a = xwingKeyPair();
    const k = newVaultKey();
    expect(await sealKeyV2(a.publicKey, k, "x")).not.toBe(await sealKeyV2(a.publicKey, k, "x"));
  });

  it("emergency access: the grantor's VK sealed to the grantee opens only for that pair", async () => {
    const grantee = xwingKeyPair();
    const [g, c] = [newId(), newId()];
    const vk = newVaultKey();
    const sealed = await sealEmergencyKeyV2(grantee.publicKey, vk, g, c);
    expect(toHex(await openEmergencyKeyV2(grantee.seed, sealed, g, c))).toBe(toHex(vk));
    await expect(openEmergencyKeyV2(grantee.seed, sealed, c, g)).rejects.toThrow();
    // An emergency seal is not a vault-key seal and the reverse.
    await expect(openVaultKeyV2(grantee.seed, sealed, g, c)).rejects.toThrow();
  });

  it("refuses tampering anywhere in the seal", async () => {
    const a = xwingKeyPair();
    const sealed = await sealKeyV2(a.publicKey, newVaultKey(), "aad");
    const flip = (s: string, i: number) => s.slice(0, i) + (s[i] === "A" ? "B" : "A") + s.slice(i + 1);
    await expect(openSealedKeyV2(a.seed, flip(sealed, 10), "aad")).rejects.toThrow(); // X-Wing ciphertext
    await expect(openSealedKeyV2(a.seed, flip(sealed, sealed.length - 5), "aad")).rejects.toThrow(); // AES-GCM
    await expect(openSealedKeyV2(a.seed, sealed, "aaD")).rejects.toThrow(); // AAD
  });

  it("refuses malformed seals", async () => {
    const a = xwingKeyPair();
    const sealed = await sealKeyV2(a.publicKey, newVaultKey(), "aad");
    for (const bad of ["", "x2.", "x2.abc.def", sealed.replace("x2.", "x3."), sealed.slice(0, 500), `x2.${sealed.slice(4)}`, sealed.replace(/\.(?=[^.]*$)/, "")]) {
      await expect(openSealedKeyV2(a.seed, bad, "aad")).rejects.toThrow();
    }
    expect(() => sealVersion("nonsense")).toThrow();
  });

  it("v1 and v2 never open each other's seals", async () => {
    const v1 = await generateAccountKeyPair();
    const v2 = xwingKeyPair();
    const [vaultId, acct] = [newId(), newId()];
    const k = newVaultKey();
    const s1 = await sealVaultKey(v1.publicKey, k, vaultId, acct);
    const s2 = await sealVaultKeyV2(v2.publicKey, k, vaultId, acct);
    expect(sealVersion(s1)).toBe(1);
    expect(sealVersion(s2)).toBe(2);
    // v2 seal into the v1 opener and v1 seal into the v2 opener: refused.
    await expect(openVaultKey(v1.privateKey, s2, vaultId, acct)).rejects.toThrow();
    await expect(openVaultKeyV2(v2.seed, s1, vaultId, acct)).rejects.toThrow();
    // A v2 wrap re-labelled to look like v1 (same SK, v1 AAD) does not open: the labels differ.
    expect(VAULT_LABEL_V2.vaultKeyAad(vaultId, acct)).not.toBe(VAULT_LABEL.vaultKeyAad(vaultId, acct));
    await expect(openSealedKeyV2(v2.seed, s2, VAULT_LABEL.vaultKeyAad(vaultId, acct))).rejects.toThrow();
    // A v1 seal sealed under the v2 label still needs the v1 opener's label.
    const s1v2label = await sealKey(v1.publicKey, k, VAULT_LABEL_V2.vaultKeyAad(vaultId, acct));
    await expect(openVaultKey(v1.privateKey, s1v2label, vaultId, acct)).rejects.toThrow();
    expect(toHex(await openSealedKey(v1.privateKey, s1, VAULT_LABEL.vaultKeyAad(vaultId, acct)))).toBe(toHex(k));
  });

  it("openVaultKeyAny / openEmergencyKeyAny dispatch on the version", async () => {
    const v1 = await generateAccountKeyPair();
    const v2 = xwingKeyPair();
    const [vaultId, acct] = [newId(), newId()];
    const k = newVaultKey();
    const s1 = await sealVaultKey(v1.publicKey, k, vaultId, acct);
    const s2 = await sealVaultKeyV2(v2.publicKey, k, vaultId, acct);
    const keys = { privateKey: v1.privateKey, seed: v2.seed };
    expect(toHex(await openVaultKeyAny(keys, s1, vaultId, acct))).toBe(toHex(k));
    expect(toHex(await openVaultKeyAny(keys, s2, vaultId, acct))).toBe(toHex(k));
    await expect(openVaultKeyAny({ privateKey: v1.privateKey }, s2, vaultId, acct)).rejects.toThrow(/no v2 key/);
    await expect(openVaultKeyAny({ seed: v2.seed }, s1, vaultId, acct)).rejects.toThrow(/no v1 key/);
    const e2 = await sealEmergencyKeyV2(v2.publicKey, k, vaultId, acct);
    expect(toHex(await openEmergencyKeyAny(keys, e2, vaultId, acct))).toBe(toHex(k));
  });

  it("wraps the X-Wing seed under the VK, bound to the account, apart from the v1 key", async () => {
    const vk = newVaultKey();
    const acct = newId();
    const kp = xwingKeyPair();
    const w = await wrapPrivateKeyV2(vk, kp.seed, acct);
    expect(toHex(await unwrapPrivateKeyV2(vk, w, acct))).toBe(toHex(kp.seed));
    await expect(unwrapPrivateKeyV2(vk, w, newId())).rejects.toThrow();
    await expect(unwrapPrivateKey(vk, w, acct)).rejects.toThrow(); // v1 label
    await expect(wrapPrivateKeyV2(vk, new Uint8Array(31), acct)).rejects.toThrow();
  });
});

describe("contact code v2", () => {
  it("carries the account id and the key's SHA-256, short enough to pass around", async () => {
    const kp = xwingKeyPair();
    const id = newId();
    const code = await contactCodeV2(id, kp.publicKey);
    expect(code).toMatch(/^c2\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
    const p = parseAnyContactCode(`  ${code}\n`);
    expect(p.version).toBe(2);
    if (p.version !== 2) throw new Error("unreachable");
    expect(p.accountId).toBe(id);
    expect(toB64url(p.keyHash)).toBe(toB64url(await contactKeyHash(kp.publicKey)));
    expect(await contactKeyMatches(p.keyHash, kp.publicKey)).toBe(true);
  });

  it("refuses a key the server swapped in", async () => {
    const real = xwingKeyPair();
    const swapped = xwingKeyPair();
    const p = parseAnyContactCode(await contactCodeV2(newId(), real.publicKey));
    if (p.version !== 2) throw new Error("unreachable");
    expect(await contactKeyMatches(p.keyHash, swapped.publicKey)).toBe(false);
    expect(await contactKeyMatches(p.keyHash, real.publicKey.slice(0, 1215))).toBe(false);
    expect(await contactKeyMatches(p.keyHash.slice(0, 31), real.publicKey)).toBe(false);
  });

  it("still reads v1 codes, and refuses malformed ones", async () => {
    const v1 = await generateAccountKeyPair();
    const id = newId();
    const p = parseAnyContactCode(contactCode(id, v1.publicKey));
    expect(p.version).toBe(1);
    if (p.version !== 1) throw new Error("unreachable");
    expect(toB64url(p.publicKey)).toBe(toB64url(v1.publicKey));
    const good = await contactCodeV2(id, xwingKeyPair().publicKey);
    for (const bad of ["", "c2.", `c3.${good.slice(3)}`, good.slice(0, -1), `${good}A`, "c2.short.AAAA", good.replace(".", ":")]) {
      expect(() => parseAnyContactCode(bad)).toThrow();
    }
    await expect(contactCodeV2(id, v1.publicKey)).rejects.toThrow(/1216/);
  });
});

describe("fingerprint v2", () => {
  it("is six groups of five digits, stable for a key and different per key", async () => {
    const a = xwingKeyPair();
    const fa = await keyFingerprintV2(a.publicKey);
    expect(fa).toMatch(/^\d{5}( \d{5}){5}$/);
    expect(await keyFingerprintV2(xwingKeyPair(a.seed).publicKey)).toBe(fa);
    expect(await keyFingerprintV2(xwingKeyPair().publicKey)).not.toBe(fa);
  });

  it("never equals the v1 fingerprint of the X25519 half of the same key", async () => {
    const a = xwingKeyPair();
    const x25519Half = a.publicKey.slice(1184);
    expect(await keyFingerprintV2(a.publicKey)).not.toBe(await keyFingerprint(x25519Half));
  });

  it("is pinned for a fixed key (changing the label or digit rule breaks people's comparisons)", async () => {
    const kp = xwingKeyPair(new Uint8Array(32).fill(7));
    expect(await keyFingerprintV2(kp.publicKey)).toMatchInlineSnapshot(`"54214 34784 63846 28647 87733 51291"`);
    expect(await contactCodeV2("AAAAAAAAAAAAAAAAAAAAAA", kp.publicKey)).toMatchInlineSnapshot(`"c2.AAAAAAAAAAAAAAAAAAAAAA.dX0mtESbRGubiqAzltfIYRDBM05_ACLhxXflR4V0yww"`);
  });

  it("refuses a v1-sized key", async () => {
    await expect(keyFingerprintV2(new Uint8Array(32))).rejects.toThrow();
  });
});
