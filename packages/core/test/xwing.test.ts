// X-Wing (docs/PQ_SHARING.md §2, audit T-60): the wrapper against the draft's
// test vectors and against an independent implementation (@hpke/hybridkem-x-wing).
// Vectors: draft-connolly-cfrg-xwing-kem, spec/test-vectors.json (fetched 2026-12-11).
import { readFileSync } from "node:fs";
import { XWing } from "@hpke/hybridkem-x-wing";
import { describe, expect, it } from "vitest";
import { XWING, toHex, xwingDecapsulate, xwingEncapsulate, xwingKeyPair, xwingPublicKey } from "../src/index.ts";

const vectors = JSON.parse(readFileSync(new URL("./vectors/xwing-draft.json", import.meta.url), "utf8")) as {
  seed: string; eseed: string; ss: string; sk: string; pk: string; ct: string;
}[];
const hex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));

describe("X-Wing: draft test vectors", () => {
  it("has the draft's vectors", () => expect(vectors.length).toBeGreaterThanOrEqual(3));
  for (const [i, v] of vectors.entries()) {
    it(`vector ${i}: keygen, encapsulate, decapsulate`, () => {
      const kp = xwingKeyPair(hex(v.seed));
      expect(toHex(kp.seed)).toBe(v.sk);
      expect(toHex(kp.publicKey)).toBe(v.pk);
      expect(toHex(xwingPublicKey(hex(v.sk)))).toBe(v.pk);
      const e = xwingEncapsulate(kp.publicKey, hex(v.eseed));
      expect(toHex(e.cipherText)).toBe(v.ct);
      expect(toHex(e.sharedSecret)).toBe(v.ss);
      expect(toHex(xwingDecapsulate(hex(v.ct), kp.seed))).toBe(v.ss);
    });
  }
});

describe("X-Wing: cross-check with @hpke/hybridkem-x-wing", () => {
  const other = new XWing();
  it("derives the same public key from the same seed", async () => {
    for (let i = 0; i < 5; i++) {
      const mine = xwingKeyPair();
      const theirs = await other.generateKeyPairDerand(mine.seed);
      expect(toHex(new Uint8Array(await other.serializePublicKey(theirs.publicKey)))).toBe(toHex(mine.publicKey));
    }
  });
  it("our encapsulation opens with theirs, and theirs with ours", async () => {
    for (let i = 0; i < 5; i++) {
      const mine = xwingKeyPair();
      const theirs = await other.generateKeyPairDerand(mine.seed);
      const a = xwingEncapsulate(mine.publicKey);
      const ssTheirs = new Uint8Array(await other.decap({ recipientKey: theirs, enc: a.cipherText }));
      expect(toHex(ssTheirs)).toBe(toHex(a.sharedSecret));
      const b = await other.encap({ recipientPublicKey: theirs.publicKey });
      expect(toHex(xwingDecapsulate(new Uint8Array(b.enc), mine.seed))).toBe(toHex(new Uint8Array(b.sharedSecret)));
    }
  });
});

describe("X-Wing: wrapper", () => {
  it("has the fixed sizes", () => {
    const kp = xwingKeyPair();
    const e = xwingEncapsulate(kp.publicKey);
    expect([kp.seed.length, kp.publicKey.length, e.cipherText.length, e.sharedSecret.length]).toEqual([
      XWING.seed, XWING.publicKey, XWING.cipherText, XWING.sharedSecret,
    ]);
  });
  it("encapsulates afresh every time", () => {
    const kp = xwingKeyPair();
    expect(toHex(xwingEncapsulate(kp.publicKey).sharedSecret)).not.toBe(toHex(xwingEncapsulate(kp.publicKey).sharedSecret));
  });
  it("gives another secret for another key or a tampered ciphertext (implicit rejection)", () => {
    const a = xwingKeyPair();
    const b = xwingKeyPair();
    const e = xwingEncapsulate(a.publicKey);
    expect(toHex(xwingDecapsulate(e.cipherText, b.seed))).not.toBe(toHex(e.sharedSecret));
    const bad = e.cipherText.slice();
    bad[5]! ^= 1;
    expect(toHex(xwingDecapsulate(bad, a.seed))).not.toBe(toHex(e.sharedSecret));
  });
  it("refuses wrong lengths", () => {
    const kp = xwingKeyPair();
    expect(() => xwingKeyPair(new Uint8Array(31))).toThrow(/seed/);
    expect(() => xwingEncapsulate(new Uint8Array(32))).toThrow(/public key/);
    expect(() => xwingEncapsulate(kp.publicKey, new Uint8Array(32))).toThrow(/encapsulation seed/);
    expect(() => xwingDecapsulate(new Uint8Array(1119), kp.seed)).toThrow(/ciphertext/);
    expect(() => xwingPublicKey(new Uint8Array(33))).toThrow(/seed/);
  });
});
