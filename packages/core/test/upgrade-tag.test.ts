// #1762 (audit T-60, docs/PQ_SHARING.md §3.4): the emergency-access upgrade tag binds a grantee's
// X-Wing key to the v1 key the grantor sealed to; the grantor keeps that v1 key under its own VK.
import { describe, expect, it } from "vitest";
import {
  emergencyUpgradeTag,
  generateAccountKeyPair,
  newId,
  newVaultKey,
  unwrapEmergencyPin,
  verifyEmergencyUpgradeTag,
  wrapEmergencyPin,
  xwingKeyPair,
} from "../src/index.ts";

describe("emergency upgrade tag", () => {
  it("the grantor verifies the grantee's tag; any other key, id or X-Wing key does not", async () => {
    const m = await generateAccountKeyPair(); // grantee
    const g = await generateAccountKeyPair(); // grantor
    const mId = newId();
    const gId = newId();
    const pk2 = xwingKeyPair().publicKey;
    const tag = await emergencyUpgradeTag(m.privateKey, mId, gId, g.publicKey, pk2);
    expect(tag).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, mId, m.publicKey, pk2, tag)).toBe(true);

    // the server announces another X-Wing key with the same tag
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, mId, m.publicKey, xwingKeyPair().publicKey, tag)).toBe(false);
    // the server swaps in its own v1 key for the grantee and makes a tag with it: the grantor checks against its pin
    const fake = await generateAccountKeyPair();
    const forged = await emergencyUpgradeTag(fake.privateKey, mId, gId, g.publicKey, pk2);
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, mId, m.publicKey, pk2, forged)).toBe(false);
    // ids are bound both ways
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, newId(), m.publicKey, pk2, tag)).toBe(false);
    expect(await verifyEmergencyUpgradeTag(g.privateKey, newId(), mId, m.publicKey, pk2, tag)).toBe(false);
    // another grantor cannot use it
    const g2 = await generateAccountKeyPair();
    expect(await verifyEmergencyUpgradeTag(g2.privateKey, gId, mId, m.publicKey, pk2, tag)).toBe(false);
    // malformed tags are refused, not thrown (the flipped character is mid-tag: the last base64url character
    // carries unused low bits, so changing it there could decode to the same bytes)
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, mId, m.publicKey, pk2, "x")).toBe(false);
    expect(await verifyEmergencyUpgradeTag(g.privateKey, gId, mId, m.publicKey, pk2, tag.slice(0, 10) + (tag[10] === "A" ? "B" : "A") + tag.slice(11))).toBe(false);
  });

  it("a wrong-sized X-Wing key is refused", async () => {
    const m = await generateAccountKeyPair();
    const g = await generateAccountKeyPair();
    await expect(emergencyUpgradeTag(m.privateKey, newId(), newId(), g.publicKey, new Uint8Array(32))).rejects.toThrow();
  });

  it("the pin opens only with the grantor's VK and the same two ids", async () => {
    const vk = newVaultKey();
    const m = await generateAccountKeyPair();
    const gId = newId();
    const mId = newId();
    const pin = await wrapEmergencyPin(vk, m.publicKey, gId, mId);
    expect(await unwrapEmergencyPin(vk, pin, gId, mId)).toEqual(m.publicKey);
    await expect(unwrapEmergencyPin(newVaultKey(), pin, gId, mId)).rejects.toThrow();
    await expect(unwrapEmergencyPin(vk, pin, mId, gId)).rejects.toThrow();
  });
});
