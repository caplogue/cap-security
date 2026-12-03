// Device key (v0.22): an optional second secret kept only on the user's devices,
// mixed into the master key. Against the real Worker:
// - turning it on re-wraps the vault; prelogin then says so (and fakes it for
//   unknown emails in the same shape)
// - a device without the key cannot sign in with the password alone, with the
//   key it can; a wrong key gives no session
// - changing the password keeps the device key; turning it off drops it
// - the offline copy needs the key too
// - the recovery code works without it and turns it off
import { afterEach, describe, expect, inject, it, vi } from "vitest";
import { CapClient, DeviceKeyRequired, isDeviceKey, memoryDeviceKeys, newDeviceKey, newId, parseDeviceKey, formatDeviceKey } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "device key test master password, long enough";

const prelogin = async (email: string) =>
  (await fetch(baseUrl + "/api/prelogin", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }) })).json() as Promise<
    Record<string, unknown>
  >;

async function account(tag: string) {
  const email = `dk-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  c.deviceKeys = memoryDeviceKeys();
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

afterEach(() => vi.unstubAllGlobals());

describe("device key format", () => {
  it("reads what it writes, forgiving case, spaces and the prefix", () => {
    const k = newDeviceKey();
    expect(k).toMatch(/^CAPK(-[A-Z2-7]{1,5}){6}$/);
    expect(isDeviceKey(k.toLowerCase().replace(/-/g, " "))).toBe(true);
    expect(isDeviceKey(k.replace(/^CAPK-/, ""))).toBe(true);
    expect(formatDeviceKey(parseDeviceKey(k))).toBe(k);
    expect(isDeviceKey("CAPK-ABCDE")).toBe(false);
    expect(isDeviceKey(k.slice(0, -1) + "1")).toBe(false);
  });
});

describe("device key", () => {
  it("is off by default; prelogin always has the same shape", async () => {
    const { email } = await account("off");
    const real = await prelogin(email);
    const fake = await prelogin(`nobody-${newId()}@example.test`);
    expect(real.device_key).toBe(false);
    expect(Object.keys(real)).toEqual(Object.keys(fake));
    expect(typeof fake.device_key).toBe("boolean");
  });

  it("answers some unknown emails as using a device key, the same way each time", async () => {
    const seen = new Set<boolean>();
    for (let i = 0; i < 60 && seen.size < 2; i++) {
      const e = `fake-${i}-${newId()}@example.test`;
      const a = await prelogin(e);
      expect((await prelogin(e)).device_key).toBe(a.device_key);
      seen.add(a.device_key as boolean);
    }
    expect(seen.has(true)).toBe(true);
  });

  it("once on, a new device needs the key; the password alone and a wrong key give no session", async () => {
    const { c, email } = await account("on");
    await c.putItem(newId(), 0, { title: "Kept", password: "s3cret" });
    await expect(c.enableDeviceKey(email, "wrong password, long enough to try")).rejects.toThrow(/wrong master password/);
    const dk = await c.enableDeviceKey(email, pw);
    expect(isDeviceKey(dk)).toBe(true);
    expect(c.usesDeviceKey).toBe(true);
    expect((await prelogin(email)).device_key).toBe(true);

    const bare = new CapClient(baseUrl);
    bare.deviceKeys = memoryDeviceKeys();
    await expect(bare.login(email, pw)).rejects.toBeInstanceOf(DeviceKeyRequired);

    const wrong = new CapClient(baseUrl);
    wrong.deviceKeys = memoryDeviceKeys({ [email]: newDeviceKey() });
    await expect(wrong.login(email, pw)).rejects.toThrow();

    // the key typed from the emergency kit, in any spelling
    await bare.rememberDeviceKey(email, dk.toLowerCase().replace(/-/g, " "));
    await bare.login(email, pw);
    const { items } = await bare.sync();
    expect(items.find((i) => i.body?.title === "Kept")?.body?.password).toBe("s3cret");
  });

  it("stays on through a password change, and can be turned off", async () => {
    const { c, email } = await account("change");
    const dk = await c.enableDeviceKey(email, pw);
    const pw2 = pw + " (changed)";
    await c.changePassword(pw2);
    expect((await prelogin(email)).device_key).toBe(true);

    const d2 = new CapClient(baseUrl);
    d2.deviceKeys = memoryDeviceKeys({ [email]: dk });
    await d2.login(email, pw2);
    expect(d2.usesDeviceKey).toBe(true);

    await d2.disableDeviceKey(email, pw2);
    expect(d2.usesDeviceKey).toBe(false);
    expect((await prelogin(email)).device_key).toBe(false);
    const d3 = new CapClient(baseUrl);
    await d3.login(email, pw2); // no store at all: the password alone opens it again
  });

  it("is needed by the offline copy too", async () => {
    const { c, email } = await account("offline");
    const dk = await c.enableDeviceKey(email, pw);
    await c.sync();
    const snap = await c.offlineSnapshot(email);
    expect(snap.device_key).toBe(true);
    vi.stubGlobal("fetch", () => Promise.reject(new Error("network used")));
    const other = new CapClient(baseUrl);
    other.deviceKeys = memoryDeviceKeys();
    await expect(other.unlockOffline(snap, pw)).rejects.toBeInstanceOf(DeviceKeyRequired);
    other.deviceKeys = memoryDeviceKeys({ [email]: dk });
    await other.unlockOffline(snap, pw);
    expect(other.isOffline).toBe(true);
  });

  it("the recovery code works without it and turns it off", async () => {
    const { c, email, recoveryCode } = await account("recover");
    await c.enableDeviceKey(email, pw);
    const lost = new CapClient(baseUrl);
    lost.deviceKeys = memoryDeviceKeys();
    const pw2 = pw + " (recovered)";
    const r = await lost.recover(email, recoveryCode, pw2);
    expect(r.unlocked).toBe(true);
    expect((await prelogin(email)).device_key).toBe(false);
  });
});
