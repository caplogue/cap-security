import { describe, expect, it } from "vitest";
import {
  CHARSETS,
  DEFAULT_KDF,
  LABEL,
  assertKdfUpgradeOnly,
  decryptItem,
  deriveRecoveryAuthKey,
  checkServerUrl,
  unwrapVaultKeyWithPasskey,
  wrapVaultKeyForPasskey,
  deriveAuthKey,
  deriveKek,
  deriveMasterKey,
  encryptItem,
  fromB64url,
  generatePassword,
  isKdfAcceptable,
  isKdfDowngrade,
  newId,
  newRecoveryCode,
  newSalt,
  newVaultKey,
  parseRecoveryCode,
  randomInt,
  toB64url,
  unwrap,
  unwrapVaultKey,
  unwrapVaultKeyWithRecovery,
  utf8,
  wrap,
  wrapVaultKey,
  wrapVaultKeyForRecovery,
} from "../src/index.ts";

const tamper = (blob: string, at: number) => {
  const b = fromB64url(blob);
  b[at] ^= 0x01;
  return toB64url(b);
};

describe("wrap / unwrap", () => {
  const key = newVaultKey();

  it("round-trips and uses version(1) || nonce(12) || ct+tag", async () => {
    const blob = await wrap(key, utf8("hello"), "aad");
    const raw = fromB64url(blob);
    expect(raw[0]).toBe(1);
    expect(raw.length).toBe(1 + 12 + 5 + 16);
    expect(new TextDecoder().decode(await unwrap(key, blob, "aad"))).toBe("hello");
  });

  it("uses a fresh nonce each time", async () => {
    expect(await wrap(key, utf8("x"), "a")).not.toBe(await wrap(key, utf8("x"), "a"));
  });

  it("fails on AAD mismatch", async () => {
    const blob = await wrap(key, utf8("hello"), "cap/v1/ik|A");
    await expect(unwrap(key, blob, "cap/v1/ik|B")).rejects.toThrow("decryption failed");
  });

  it("fails on tampering (nonce, ciphertext, tag)", async () => {
    const blob = await wrap(key, utf8("hello world"), "aad");
    const n = fromB64url(blob).length;
    for (const at of [1, 13, n - 1]) {
      await expect(unwrap(key, tamper(blob, at), "aad")).rejects.toThrow();
    }
  });

  it("rejects unknown version and truncated input", async () => {
    const blob = await wrap(key, utf8("hello"), "aad");
    await expect(unwrap(key, tamper(blob, 0), "aad")).rejects.toThrow("version");
    await expect(unwrap(key, toB64url(fromB64url(blob).subarray(0, 20)), "aad")).rejects.toThrow("short");
  });

  it("fails with the wrong key", async () => {
    const blob = await wrap(key, utf8("hello"), "aad");
    await expect(unwrap(newVaultKey(), blob, "aad")).rejects.toThrow("decryption failed");
  });
});

describe("items", () => {
  const vk = newVaultKey();
  const body = { title: "Example", username: "me", password: "p@ss" };

  it("round-trips", async () => {
    const enc = await encryptItem(vk, "item-0000000000000001", 3, body);
    expect(await decryptItem(vk, "item-0000000000000001", 3, enc)).toEqual(body);
  });

  it("is bound to item id and revision", async () => {
    const enc = await encryptItem(vk, "item-0000000000000001", 3, body);
    await expect(decryptItem(vk, "item-0000000000000002", 3, enc)).rejects.toThrow();
    await expect(decryptItem(vk, "item-0000000000000001", 2, enc)).rejects.toThrow();
  });

  it("detects a swapped item key", async () => {
    const a = await encryptItem(vk, "item-0000000000000001", 1, body);
    const b = await encryptItem(vk, "item-0000000000000001", 1, body);
    await expect(decryptItem(vk, "item-0000000000000001", 1, { wrapped_ik: b.wrapped_ik, body: a.body })).rejects.toThrow();
  });
});

describe("key hierarchy (Argon2id, real parameters)", () => {
  const salt = newSalt();
  const account = newId();

  it("derives stable, distinct AK and KEK; wrong password fails to unwrap VK", async () => {
    const mk = await deriveMasterKey("correct horse battery staple", salt, DEFAULT_KDF);
    const mk2 = await deriveMasterKey("correct horse battery staple", salt, DEFAULT_KDF);
    expect(toB64url(mk)).toBe(toB64url(mk2));
    const ak = await deriveAuthKey(mk);
    const kek = await deriveKek(mk);
    expect(toB64url(ak)).not.toBe(toB64url(kek));

    const vk = newVaultKey();
    const wrapped = await wrapVaultKey(kek, vk, account);
    expect(toB64url(await unwrapVaultKey(kek, wrapped, account))).toBe(toB64url(vk));
    // VK is bound to its account
    await expect(unwrapVaultKey(kek, wrapped, newId())).rejects.toThrow();

    const bad = await deriveMasterKey("correct horse battery stapler", salt, DEFAULT_KDF);
    await expect(unwrapVaultKey(await deriveKek(bad), wrapped, account)).rejects.toThrow("decryption failed");
    expect(toB64url(await deriveAuthKey(bad))).not.toBe(toB64url(ak));
  }, 60_000);

  it("refuses weak KDF parameters", async () => {
    await expect(deriveMasterKey("pw", salt, { m: 1024, t: 1, p: 1 })).rejects.toThrow("weak");
  });

  it("uses the documented labels", () => {
    expect(LABEL.vkAad("A")).toBe("cap/v1/vk|A");
    expect(LABEL.ikAad("I")).toBe("cap/v1/ik|I");
    expect(LABEL.itemAad("I", 7)).toBe("cap/v1/item|I|7");
  });
});

describe("KDF downgrade protection", () => {
  it("accepts equal or higher, rejects lower on any axis", () => {
    expect(isKdfDowngrade(DEFAULT_KDF, DEFAULT_KDF)).toBe(false);
    expect(isKdfDowngrade(DEFAULT_KDF, { ...DEFAULT_KDF, m: 131072 })).toBe(false);
    expect(isKdfDowngrade({ m: 131072, t: 3, p: 4 }, DEFAULT_KDF)).toBe(true);
    expect(isKdfDowngrade({ m: 65536, t: 4, p: 4 }, { m: 262144, t: 3, p: 4 })).toBe(true);
    expect(() => assertKdfUpgradeOnly({ m: 131072, t: 3, p: 4 }, DEFAULT_KDF)).toThrow("only be raised");
    expect(() => assertKdfUpgradeOnly(DEFAULT_KDF, { m: 131072, t: 3, p: 4 })).not.toThrow();
  });

  it("enforces the floor and ceiling", () => {
    expect(isKdfAcceptable(DEFAULT_KDF)).toBe(true);
    expect(isKdfAcceptable({ m: 32768, t: 3, p: 4 })).toBe(false);
    expect(isKdfAcceptable({ m: 65536, t: 3, p: 1000 })).toBe(false);
    expect(isKdfAcceptable({ m: 65536.5, t: 3, p: 4 } as never)).toBe(false);
  });
});

describe("password generator", () => {
  it("honours length and classes", () => {
    for (let i = 0; i < 200; i++) {
      const pw = generatePassword({ length: 12 });
      expect(pw).toHaveLength(12);
      for (const set of Object.values(CHARSETS)) expect([...pw].some((c) => set.includes(c))).toBe(true);
    }
    expect(generatePassword({ length: 30, upper: false, symbols: false })).toMatch(/^[a-z2-9]{30}$/);
    expect(() => generatePassword({ lower: false, upper: false, digits: false, symbols: false })).toThrow();
  });

  it("randomInt is roughly uniform", () => {
    const counts = new Array(7).fill(0);
    for (let i = 0; i < 70_000; i++) counts[randomInt(7)]++;
    for (const c of counts) expect(Math.abs(c - 10_000)).toBeLessThan(600);
  });
});

describe("recovery code", () => {
  it("round-trips 256 bits and unwraps the VK", async () => {
    const rc = newRecoveryCode();
    expect(toB64url(parseRecoveryCode(rc.code))).toBe(toB64url(rc.bytes));
    expect(toB64url(parseRecoveryCode(rc.code.toLowerCase().replace(/-/g, " ")))).toBe(toB64url(rc.bytes));
    const vk = newVaultKey();
    const acct = newId();
    const w = await wrapVaultKeyForRecovery(rc.code, vk, acct);
    expect(toB64url(await unwrapVaultKeyWithRecovery(rc.code, w, acct))).toBe(toB64url(vk));
    await expect(unwrapVaultKeyWithRecovery(newRecoveryCode().code, w, acct)).rejects.toThrow();
    expect(() => parseRecoveryCode("ABCD-EFGH")).toThrow();
  });
});

describe("recovery auth key", () => {
  it("is stable, 32 bytes, and cannot unwrap the VK", async () => {
    const rc = newRecoveryCode();
    const a = await deriveRecoveryAuthKey(rc.code);
    expect(a).toHaveLength(32);
    expect(toB64url(await deriveRecoveryAuthKey(rc.code.toLowerCase()))).toBe(toB64url(a));
    const vk = newVaultKey();
    const acct = newId();
    const w = await wrapVaultKeyForRecovery(rc.code, vk, acct);
    // RAK is a different HKDF label from RK, so it is useless for decryption
    const { unwrap } = await import("../src/crypto.ts");
    await expect(unwrap(a, w, LABEL.vkAad(acct))).rejects.toThrow();
  });
});

describe("passkey wrap (PRF)", () => {
  it("wraps the same VK, bound to the account, and rejects short PRF output", async () => {
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const vk = newVaultKey();
    const acct = newId();
    const w = await wrapVaultKeyForPasskey(prf, vk, acct);
    expect(toB64url(await unwrapVaultKeyWithPasskey(prf, w, acct))).toBe(toB64url(vk));
    await expect(unwrapVaultKeyWithPasskey(crypto.getRandomValues(new Uint8Array(32)), w, acct)).rejects.toThrow();
    await expect(unwrapVaultKeyWithPasskey(prf, w, newId())).rejects.toThrow();
    await expect(wrapVaultKeyForPasskey(new Uint8Array(16), vk, acct)).rejects.toThrow();
  });
});

describe("server URL", () => {
  it("allows https and loopback http only", () => {
    expect(checkServerUrl("https://vault.example.com/")).toBe("https://vault.example.com");
    expect(checkServerUrl("http://localhost:8787")).toBe("http://localhost:8787");
    expect(checkServerUrl("http://127.0.0.1:8787")).toBe("http://127.0.0.1:8787");
    expect(checkServerUrl("http://[::1]:8787")).toBe("http://[::1]:8787");
    expect(() => checkServerUrl("http://vault.example.com")).toThrow(/insecure/);
    expect(() => checkServerUrl("http://localhost.example.com")).toThrow(/insecure/);
    expect(() => checkServerUrl("ftp://vault.example.com")).toThrow(/insecure/);
    expect(() => checkServerUrl("not a url")).toThrow(/invalid/);
  });
});

describe("item lists keyed by (vault, id)", () => {
  it("an item in another vault with the same id does not shadow yours", async () => {
    const { applySync, itemKey } = await import("../src/items.ts");
    const list = new Map();
    const mine = { vault_id: "personalVaultId00000", id: "sameItemId0000000000", revision: 1, deleted: false, updated_at: 1, body: { title: "my bank" } };
    const theirs = { ...mine, vault_id: "sharedVaultId0000000", body: { title: "evil twin", url: "https://phish.example" } };
    applySync(list, [mine, theirs]);
    expect(list.size).toBe(2);
    expect(list.get(itemKey(mine)).body.title).toBe("my bank");
    // a tombstone in the shared vault removes only the shared copy
    applySync(list, [{ ...theirs, deleted: true, body: null }]);
    expect([...list.values()].map((i) => i.body.title)).toEqual(["my bank"]);
    // skipped vaults stay out
    applySync(list, [theirs], (v) => v === theirs.vault_id);
    expect(list.size).toBe(1);
  });
});
