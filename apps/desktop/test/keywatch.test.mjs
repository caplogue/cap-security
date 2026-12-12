// #1658: the pull-out lock decides on the USB device list alone.
import { describe, expect, it } from "vitest";
import { hasKey, keyWatch, YUBICO } from "../src/keywatch.mjs";

const yubi = { vendorId: YUBICO };
const mouse = { vendorId: 0x046d };

function setup(initial) {
  let devices = initial;
  let locks = 0;
  const w = keyWatch({ list: async () => devices, lock: () => locks++ });
  return { w, set: (d) => (devices = d), locks: () => locks };
}

describe("desktop: pulling the YubiKey out locks the vault (#1658)", () => {
  it("knows a Yubico device by its vendor id 0x1050", () => {
    expect(hasKey([mouse, yubi])).toBe(true);
    expect(hasKey([mouse])).toBe(false);
    expect(hasKey([])).toBe(false);
    expect(hasKey(undefined)).toBe(false);
  });

  it("locks once no Yubico device is left", async () => {
    const t = setup([mouse, yubi]);
    expect(await t.w.arm(true)).toBe(true);
    t.set([mouse]);
    expect(await t.w.changed()).toBe(true);
    expect(t.locks()).toBe(1);
    expect(t.w.armed).toBe(false);
    // locked once: later changes do nothing
    expect(await t.w.changed()).toBe(false);
    expect(t.locks()).toBe(1);
  });

  it("stays open while another Yubico key is still plugged in", async () => {
    const t = setup([yubi, { vendorId: YUBICO }]);
    await t.w.arm(true);
    t.set([yubi]);
    expect(await t.w.changed()).toBe(false);
    t.set([mouse, yubi]);
    expect(await t.w.changed()).toBe(false);
    expect(t.locks()).toBe(0);
  });

  it("never locks when the vault was not opened with a key (password, Windows Hello)", async () => {
    const t = setup([yubi]);
    t.set([]);
    expect(await t.w.changed()).toBe(false);
    await t.w.arm(false);
    expect(await t.w.changed()).toBe(false);
    expect(t.locks()).toBe(0);
  });

  it("is not armed when no USB key is plugged in (the key was NFC or a phone)", async () => {
    const t = setup([mouse]);
    expect(await t.w.arm(true)).toBe(false);
    expect(await t.w.changed()).toBe(false);
    expect(t.locks()).toBe(0);
  });

  it("a list that cannot be read does not lock", async () => {
    let fail = false;
    let locks = 0;
    const w = keyWatch({ list: async () => (fail ? Promise.reject(new Error("usb")) : [yubi]), lock: () => locks++ });
    await w.arm(true);
    fail = true;
    expect(await w.changed()).toBe(false);
    expect(locks).toBe(0);
    expect(w.armed).toBe(true);
  });

  it("a lock (arm false) during a check wins", async () => {
    let release;
    let devices = [yubi];
    let locks = 0;
    const w = keyWatch({ list: () => new Promise((r) => (release = () => r(devices))), lock: () => locks++ });
    const a = w.arm(true);
    release();
    await a;
    devices = [];
    const c = w.changed();
    await w.arm(false);
    release();
    expect(await c).toBe(false);
    expect(locks).toBe(0);
  });
});
