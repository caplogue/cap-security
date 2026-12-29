// #665 iPad: the iOS app without NFC has no key bridge (window.CAPYubiKey); the page opens the vault with WebAuthn
// and only tells the app's watch (window.CAPKeyWatch) that it was opened with a removable key, and when it closed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { keyPullAvailable, keyPullOff, nfcLimitAvailable, setKeyPull, unlockedWith } from "../src/ui/keypull.ts";

const IPAD = "Mozilla/5.0 (iPad; CPU OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/1.0.0";
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 CAPSecurityiOS/1.0.0";
const ANDROID = "Mozilla/5.0 (Linux; Android 17; wv) CAPSecurityAndroid/0.39.6";
const SAFARI = "Mozilla/5.0 (iPad; CPU OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1";

type Sent = { op?: string; on?: boolean; minutes?: number };

function stage(ua: string, o: { watch?: boolean | "broken"; yubi?: boolean; desktop?: boolean } = {}) {
  const store = new Map<string, string>();
  const pad: Sent[] = [];
  const yubi: Sent[] = [];
  const desktop: boolean[] = [];
  const win: Record<string, unknown> = {};
  if (o.watch !== undefined) {
    win.CAPKeyWatch = {
      postMessage(json: string) {
        const m = JSON.parse(json) as Sent;
        pad.push(m);
        if (o.watch === "broken") return Promise.reject(new Error("no handler"));
        return Promise.resolve(JSON.stringify({ watching: m.on === true && o.watch === true }));
      },
    };
  }
  if (o.yubi) win.CAPYubiKey = { postMessage: (json: string) => void yubi.push(JSON.parse(json) as Sent), addEventListener() {} };
  vi.stubGlobal("navigator", { userAgent: ua });
  vi.stubGlobal("window", win);
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
  vi.stubGlobal("capDesktop", o.desktop ? { keyWatch: true, keyUnlocked: (on: boolean) => void desktop.push(on) } : undefined);
  return { store, pad, yubi, desktop };
}

const settle = () => new Promise((r) => setTimeout(r, 0));

afterEach(() => vi.unstubAllGlobals());

describe("pulling the key out on an iPad (the iOS app without its key bridge)", () => {
  it("tells the app's watch and shows the switch once the app has watched a key", async () => {
    const s = stage(IPAD, { watch: true });
    expect(keyPullAvailable()).toBe(false);
    unlockedWith("cross-platform");
    await settle();
    expect(s.pad).toEqual([{ op: "unlocked", on: true }]);
    expect(s.store.get("cap.keyWatch")).toBe("1");
    expect(keyPullAvailable()).toBe(true);
    expect(nfcLimitAvailable()).toBe(false);
    keyPullOff();
    expect(s.pad[1]).toEqual({ op: "unlocked", on: false });
    expect(keyPullAvailable()).toBe(true);
  });

  it("does not show the switch when the app cannot see the key (no smart card slot, a phone over a QR code)", async () => {
    const s = stage(IPAD, { watch: false });
    unlockedWith("cross-platform");
    await settle();
    expect(s.pad).toEqual([{ op: "unlocked", on: true }]);
    expect(s.store.has("cap.keyWatch")).toBe(false);
    expect(keyPullAvailable()).toBe(false);
  });

  it("does not arm for the master password, a passkey of the device, or with the switch off", async () => {
    const s = stage(IPAD, { watch: true });
    unlockedWith(undefined);
    unlockedWith("platform");
    setKeyPull(false);
    unlockedWith("cross-platform");
    await settle();
    expect(s.pad.every((m) => m.op === "unlocked" && m.on === false)).toBe(true);
    expect(s.pad.length).toBe(4); // three unlocks and setKeyPull(false)'s own keyPullOff
    expect(keyPullAvailable()).toBe(false);
  });

  it("survives a watch that fails", async () => {
    const s = stage(IPAD, { watch: "broken" });
    expect(() => unlockedWith("cross-platform")).not.toThrow();
    await settle();
    expect(s.pad.length).toBe(1);
    expect(keyPullAvailable()).toBe(false);
  });

  it("an iPad app without the watch (an older app, no entitlement) sends nothing", () => {
    stage(IPAD);
    expect(() => unlockedWith("cross-platform")).not.toThrow();
    expect(keyPullAvailable()).toBe(false);
  });
});

describe("the other places are as before", () => {
  it("iPhone (NFC): only the app's key bridge is told, with the minutes", async () => {
    const s = stage(IPHONE, { yubi: true, watch: true });
    expect(keyPullAvailable()).toBe(true);
    expect(nfcLimitAvailable()).toBe(true);
    unlockedWith("cross-platform");
    keyPullOff();
    await settle();
    expect(s.yubi).toEqual([{ op: "unlocked", on: true, minutes: 15 }, { op: "unlocked", on: false }]);
    expect(s.pad).toEqual([]);
    expect(s.store.has("cap.keyWatch")).toBe(false);
  });

  it("Android: only the app's key bridge is told", async () => {
    const s = stage(ANDROID, { yubi: true, watch: true });
    unlockedWith("cross-platform");
    await settle();
    expect(s.yubi).toEqual([{ op: "unlocked", on: true, minutes: 15 }]);
    expect(s.pad).toEqual([]);
  });

  it("a browser: nothing is told and the switch is not shown, even if a page object of that name exists", async () => {
    const s = stage(SAFARI, { watch: true });
    s.store.set("cap.keyWatch", "1");
    unlockedWith("cross-platform");
    keyPullOff();
    await settle();
    expect(s.pad).toEqual([]);
    expect(keyPullAvailable()).toBe(false);
  });

  it("the desktop app: its own bridge", () => {
    const s = stage("Mozilla/5.0 (Windows NT 10.0; Win64; x64) CAPSecurityDesktop/0.9.0", { desktop: true });
    expect(keyPullAvailable()).toBe(true);
    unlockedWith("cross-platform");
    keyPullOff();
    expect(s.desktop).toEqual([true, false]);
  });
});
