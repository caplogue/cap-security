import { describe, expect, it } from "vitest";
import { type KvStore, deviceKeySlot, sealedDeviceKeys } from "../src/device-keys.ts";

const memKv = () => {
  const data: Record<string, unknown> = {};
  const kv: KvStore = {
    get: async (keys) => Object.fromEntries(keys.filter((k) => k in data).map((k) => [k, data[k]])),
    set: async (o) => void Object.assign(data, o),
    remove: async (k) => void [k].flat().forEach((x) => delete data[x]),
  };
  return { data, kv };
};
const wrapKey = async () => crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
const KEY = "dk_" + "Q".repeat(43);
const plainLeft = (data: Record<string, unknown>) => JSON.stringify(data).includes(KEY);

describe("device keys in storage.local (監査 T-35)", () => {
  it("keeps no plain device key under dk: after saving, and reads it back", async () => {
    const { data, kv } = memKv();
    const k = await wrapKey();
    expect(k.extractable).toBe(false);
    const store = sealedDeviceKeys(kv, async () => k);
    await store.set("Me@Example.com ", KEY);
    expect(Object.keys(data)).toEqual(["dk:me@example.com"]);
    expect(typeof data["dk:me@example.com"]).toBe("object");
    expect(plainLeft(data)).toBe(false);
    expect(await store.get("me@example.com")).toBe(KEY);
    await store.remove("me@example.com");
    expect(data).toEqual({});
  });

  it("seals a plain dk: from an older version on the first read", async () => {
    const { data, kv } = memKv();
    const k = await wrapKey();
    data[deviceKeySlot("me@example.com")] = KEY;
    const store = sealedDeviceKeys(kv, async () => k);
    expect(await store.get("me@example.com")).toBe(KEY);
    expect(plainLeft(data)).toBe(false);
    expect(await store.get("me@example.com")).toBe(KEY);
  });

  it("does not open under another key or in another account's slot", async () => {
    const { data, kv } = memKv();
    const k = await wrapKey();
    const store = sealedDeviceKeys(kv, async () => k);
    await store.set("a@example.com", KEY);
    data["dk:b@example.com"] = data["dk:a@example.com"];
    expect(await store.get("b@example.com")).toBeNull();
    const other = await wrapKey();
    expect(await sealedDeviceKeys(kv, async () => other).get("a@example.com")).toBeNull();
    expect(await store.get("nobody@example.com")).toBeNull();
  });
});
