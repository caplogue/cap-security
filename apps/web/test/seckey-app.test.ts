// #4076: in the Android app the security key of the second step (and its registration) goes through the app's
// CAPYubiKey bridge, not the WebView's navigator.credentials (0.39.3 on Android 17: "error connecting web authen…").
import { afterEach, describe, expect, it, vi } from "vitest";
import { createSecurityKey, getPasskey, keyRequest, touchSecurityKey } from "../src/webauthn.ts";

type Sent = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function fakeApp(ua: string, answer: (m: Sent) => Sent) {
  const sent: Sent[] = [];
  let listener: ((e: { data: unknown }) => void) | null = null;
  const bridge = {
    postMessage(json: string) {
      const m = JSON.parse(json) as Sent;
      sent.push(m);
      queueMicrotask(() => listener?.({ data: JSON.stringify({ id: m.id, ...answer(m) }) }));
    },
    addEventListener(_t: string, f: (e: { data: unknown }) => void) {
      listener = f;
    },
  };
  const get = vi.fn(async () => {
    throw new Error("error connecting web authentication service");
  });
  vi.stubGlobal("navigator", { userAgent: ua, credentials: { get, create: get } });
  vi.stubGlobal("window", { CAPYubiKey: bridge });
  return { sent, get };
}

afterEach(() => vi.unstubAllGlobals());

const options = { challenge: "AAAA", rpId: "vault.example.com", timeout: 60000, userVerification: "discouraged", allowCredentials: [{ id: "a2V5MQ", type: "public-key" }] };
const credential = { id: "a2V5MQ", rawId: "a2V5MQ", type: "public-key", response: {}, clientExtensionResults: {} };

describe("second step in the Android app", () => {
  it("asks the app for the assertion, without PRF salts, and never calls navigator.credentials", async () => {
    const f = fakeApp("Mozilla/5.0 (Linux; Android 17; wv) CAPSecurityAndroid/0.39.6", () => ({ ok: true, credential }));
    expect(await touchSecurityKey(options)).toEqual(credential);
    expect(f.get).not.toHaveBeenCalled();
    expect(f.sent[0]).toMatchObject({ op: "get", salts: {}, options: { challenge: "AAAA", rpId: "vault.example.com", userVerification: "discouraged", allowCredentials: [{ id: "a2V5MQ" }] } });
  });

  it("keeps the PIN when the server asks for it (security.ts pin check)", async () => {
    const f = fakeApp("x CAPSecurityAndroid/0.39.6", () => ({ ok: true, credential }));
    await touchSecurityKey({ ...options, userVerification: "required" });
    expect(f.sent[0]!.options.userVerification).toBe("required");
  });

  it("says the app's error when the key was not used", async () => {
    fakeApp("x CAPSecurityAndroid/0.39.6", () => ({ ok: false, error: "The key was taken away." }));
    await expect(touchSecurityKey(options)).rejects.toThrow("The key was taken away.");
  });

  it("registers a security key through the app too", async () => {
    const f = fakeApp("x CAPSecurityAndroid/0.39.6", () => ({ ok: true, credential }));
    expect(await createSecurityKey({ rp: { id: "vault.example.com" }, user: { id: "dQ", name: "u" }, challenge: "AAAA" })).toEqual(credential);
    expect(f.sent[0]!.op).toBe("create");
    expect(f.get).not.toHaveBeenCalled();
  });

  it("in a browser it still uses navigator.credentials", async () => {
    const f = fakeApp("Mozilla/5.0 (Windows NT 10.0) Chrome/140", () => ({ ok: true, credential }));
    await expect(touchSecurityKey(options)).rejects.toThrow("error connecting");
    expect(f.get).toHaveBeenCalledOnce();
    expect(f.sent).toHaveLength(0);
  });

  it("in a browser every request says how the key is reached, without smart-card", async () => {
    const f = fakeApp("Mozilla/5.0 (Linux; Android 17) Chrome/159", () => ({ ok: true, credential }));
    const asked = () => (f.get.mock.calls.at(-1) as unknown as [Sent])[0].publicKey.allowCredentials.map((c: Sent) => c.transports);
    const allowCredentials = [{ id: "a2V5MQ", transports: ["nfc", "smart-card", "usb"] }, { id: "a2V5Mg" }];
    const want = [["nfc", "usb"], ["hybrid", "internal", "nfc", "usb"]];
    await expect(touchSecurityKey({ ...options, allowCredentials })).rejects.toThrow();
    expect(asked()).toEqual(want);
    const ch = { challenge_id: "x", options: { ...options, allowCredentials }, prf_salts: { a2V5MQ: "AAAA", a2V5Mg: "AAAA" } };
    vi.stubGlobal("window", {});
    await expect(getPasskey(ch as never)).rejects.toThrow();
    expect(asked()).toEqual(want);
  });
  it("#4514 in a browser: keys reached over NFC or USB carry the hint, and a key of unknown reach is widened only after a cancelled try", async () => {
    vi.stubGlobal("window", {});
    const asked: Sent[] = [];
    const get = vi.fn(async (o: Sent) => {
      asked.push(o.publicKey);
      throw new DOMException("cancelled", "NotAllowedError");
    });
    vi.stubGlobal("navigator", { userAgent: "Mozilla/5.0 (Linux; Android 17) Chrome/159", credentials: { get } });
    const allowCredentials = [{ id: "a2V5MQ", transports: ["nfc", "usb"] }, { id: "a2V5Mg", transports: ["nfc", "usb"] }];
    const o = { ...options, allowCredentials, wider: ["a2V5Mg"] };
    await expect(touchSecurityKey(o)).rejects.toThrow();
    expect(asked[0]!.hints).toEqual(["security-key"]);
    expect(asked[0]!.userVerification).toBe("discouraged");
    expect(asked[0]!.allowCredentials.map((c: Sent) => c.transports)).toEqual([["nfc", "usb"], ["nfc", "usb"]]);
    // the second try: the key whose reach was never recorded may be this device or another phone
    await expect(touchSecurityKey(o)).rejects.toThrow();
    expect(asked[1]!.hints).toBeUndefined();
    expect(asked[1]!.allowCredentials.map((c: Sent) => c.transports)).toEqual([["nfc", "usb"], ["hybrid", "internal", "nfc", "usb"]]);
    // a device's own passkey in the list: no hint (the phone must look at itself)
    expect(keyRequest({ ...options, allowCredentials: [{ id: "a2V5MQ", transports: ["internal"] }] })).not.toHaveProperty("hints");
    // a key whose reach is known is never widened
    get.mockImplementationOnce(async (q: Sent) => {
      asked.push(q.publicKey);
      return null;
    });
    await expect(touchSecurityKey({ ...options, allowCredentials })).rejects.toThrow("No security key was used.");
    expect(asked[2]!.hints).toEqual(["security-key"]);
  });
});
