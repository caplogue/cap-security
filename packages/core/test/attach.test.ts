import { describe, expect, it } from "vitest";
import { FILE_OVERHEAD, decryptFile, encryptFile, newId, utf8 } from "../src/index.ts";

describe("attachments", () => {
  it("round-trips a file, and the ciphertext reveals neither content nor name", async () => {
    const data = utf8("secret scan of a passport ".repeat(50));
    const { ref, blob } = await encryptFile(data, "passport.pdf", "application/pdf");
    expect(blob.length).toBe(data.length + FILE_OVERHEAD);
    const text = new TextDecoder("latin1").decode(blob);
    expect(text).not.toContain("passport");
    expect(ref).toMatchObject({ name: "passport.pdf", type: "application/pdf", size: data.length });
    expect(await decryptFile(ref, blob)).toEqual(data);
  });

  it("every file gets its own key", async () => {
    const a = await encryptFile(utf8("x"), "a");
    const b = await encryptFile(utf8("x"), "b");
    expect(a.ref.key).not.toBe(b.ref.key);
    await expect(decryptFile({ id: a.ref.id, key: b.ref.key }, a.blob)).rejects.toThrow("decryption failed");
  });

  it("a ciphertext served under another attachment id does not open (AAD binds the id)", async () => {
    const a = await encryptFile(utf8("hello"), "a.txt");
    await expect(decryptFile({ id: newId(), key: a.ref.key }, a.blob)).rejects.toThrow("decryption failed");
    const tampered = a.blob.slice();
    tampered[tampered.length - 1]! ^= 1;
    await expect(decryptFile(a.ref, tampered)).rejects.toThrow("decryption failed");
  });
});
