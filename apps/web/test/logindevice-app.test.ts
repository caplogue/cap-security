// #5584: the Android app's sign-in key reaches the page through the CAPKeys bridge (cloud/appkeys.ts appLoginDevice).
import { afterEach, describe, expect, it, vi } from "vitest";

type Sent = Record<string, string>;

function fakeApp(ua: string, answer: (m: Sent) => Record<string, unknown>) {
  const sent: Sent[] = [];
  const listeners: ((e: { data: unknown }) => void)[] = [];
  const bridge = {
    postMessage(json: string) {
      const m = JSON.parse(json) as Sent;
      sent.push(m);
      queueMicrotask(() => listeners.forEach((f) => f({ data: JSON.stringify({ id: m.id, ...answer(m) }) })));
    },
    addEventListener(_t: string, f: (e: { data: unknown }) => void) {
      listeners.push(f);
    },
  };
  vi.stubGlobal("navigator", { userAgent: ua });
  vi.stubGlobal("window", { CAPKeys: bridge });
  return sent;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

const UA = "Mozilla/5.0 (Linux; Android 16; Pixel 10 Build/BP2A.250805.005; wv) AppleWebKit/537.36 Chrome/140.0 Mobile Safari/537.36 CAPSecurityAndroid/0.41.0";

describe("the phone's sign-in key in the Android app", () => {
  it("asks the app for the id, a new key, a signature, and tells it the id the server gave", async () => {
    const sent = fakeApp(UA, (m) => (m.op === "login-id" ? { ok: true, key: "" } : m.op === "login-make" ? { ok: true, key: "PUB" } : m.op === "login-sign" ? { ok: true, key: "SIG" } : { ok: true }));
    const { appLoginDevice } = await import("../src/cloud/appkeys.ts");
    const d = appLoginDevice()!;
    expect(d.name).toBe("Pixel 10");
    expect(await d.id("a@example.test")).toBeNull();
    expect(await d.make("a@example.test")).toBe("PUB");
    expect(await d.sign("a@example.test", "text to sign")).toBe("SIG");
    await d.keep("a@example.test", "ID1");
    expect(sent.map((m) => [m.op, m.email, m.key])).toEqual([
      ["login-id", "a@example.test", ""],
      ["login-make", "a@example.test", ""],
      ["login-sign", "a@example.test", "text to sign"],
      ["login-keep", "a@example.test", "ID1"],
    ]);
  });

  it("an app from before these ops: making a key fails, so the sign-in goes on with the second step", async () => {
    fakeApp(UA, () => ({ ok: false, error: "unknown operation" }));
    const { appLoginDevice } = await import("../src/cloud/appkeys.ts");
    await expect(appLoginDevice()!.make("a@example.test")).rejects.toThrow("unknown operation");
  });

  it("a browser has no such key", async () => {
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Linux; Android 16; Pixel 10) Chrome/140.0 Mobile Safari/537.36" });
    vi.stubGlobal("window", {});
    const { appLoginDevice } = await import("../src/cloud/appkeys.ts");
    expect(appLoginDevice()).toBeNull();
  });

  it("names the phone from the user agent", async () => {
    const { phoneName } = await import("../src/cloud/appkeys.ts");
    expect(phoneName(UA)).toBe("Pixel 10");
    expect(phoneName("Mozilla/5.0 (Linux; Android 14; SM-S911B; wv) AppleWebKit/537.36")).toBe("SM-S911B");
    expect(phoneName("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36")).toBe("Android phone");
    expect(phoneName("something else")).toBe("Android phone");
  });
});
