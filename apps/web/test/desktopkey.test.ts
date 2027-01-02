// The desktop app's vault frees Windows from a site's waiting passkey request before it asks for its own key.
import { afterEach, describe, expect, it, vi } from "vitest";

const refused = () => new DOMException("busy", "NotAllowedError");

async function load(ua: string, answer: (m: { op: string }) => object) {
  vi.resetModules();
  const asked: string[] = [];
  const ears: ((e: { data: unknown }) => void)[] = [];
  vi.stubGlobal("navigator", { userAgent: ua });
  vi.stubGlobal("window", {
    CAPPasskey: {
      addEventListener: (_t: string, f: (e: { data: unknown }) => void) => ears.push(f),
      postMessage: (j: string) => {
        const m = JSON.parse(j) as { id: string; op: string };
        asked.push(m.op);
        queueMicrotask(() => ears.forEach((f) => f({ data: JSON.stringify({ id: m.id, ...answer(m) }) })));
      },
    },
  });
  return { ...(await import("../src/desktopkey.ts")), asked };
}

afterEach(() => vi.unstubAllGlobals());

describe("withWindowsFree", () => {
  it("gives the request back first and tries again while Windows is still busy", async () => {
    const m = await load("CAPSecurityDesktop/0.42.1", () => ({ ok: true, released: true }));
    let n = 0;
    const r = await m.withWindowsFree(async () => {
      expect(m.asked).toEqual(["release"]);
      if (++n < 3) throw refused();
      return "key";
    }, 1);
    expect([r, n]).toEqual(["key", 3]);
  });
  it("says Windows is busy when it never gets free", async () => {
    const m = await load("CAPSecurityDesktop/0.42.1", () => ({ ok: true, released: true }));
    await expect(m.withWindowsFree(() => Promise.reject(refused()), 1)).rejects.toThrow(m.WINDOWS_BUSY);
  });
  it("does not repeat a request the person cancelled, nor any other failure", async () => {
    const m = await load("CAPSecurityDesktop/0.42.1", () => ({ ok: true, released: true }));
    const now = vi.spyOn(Date, "now").mockReturnValueOnce(0).mockReturnValueOnce(m.BUSY_MS + 1);
    const call = vi.fn(() => Promise.reject(refused()));
    await expect(m.withWindowsFree(call, 1)).rejects.toMatchObject({ name: "NotAllowedError" });
    now.mockRestore();
    expect(call).toHaveBeenCalledTimes(1);
    const other = vi.fn(() => Promise.reject(new Error("x")));
    await expect(m.withWindowsFree(other, 1)).rejects.toThrow("x");
    expect(other).toHaveBeenCalledTimes(1);
  });
  it("is just the call with nothing waiting, in an older app, and in a browser", async () => {
    for (const [ua, a] of [["CAPSecurityDesktop/0.42.1", { ok: true, released: false }], ["CAPSecurityDesktop/0.41.2", { ok: false, error: "no request" }], ["Mozilla/5.0 Chrome/140", {}]] as const) {
      const m = await load(ua, () => a);
      const call = vi.fn(() => Promise.reject(refused()));
      await expect(m.withWindowsFree(call, 1)).rejects.toMatchObject({ name: "NotAllowedError" });
      expect(call).toHaveBeenCalledTimes(1);
      expect(m.asked.length).toBe(ua.startsWith("Mozilla") ? 0 : 1);
    }
  });
});
