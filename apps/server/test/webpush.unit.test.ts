// #2704: Web Push of phone approvals. The payload is encrypted to the browser as RFC 8291 says (checked here by
// decrypting it the way a browser does), the VAPID JWT verifies with the public key, only known push services
// are accepted, and a gone subscription (404/410) is removed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { b64u, encrypt, endpointOk, keysOk, pushAccount, unb64u, vapidAuth, vapidOf } from "../src/webpush.ts";
import { resetBreakers } from "../src/outbound.ts";

const te = new TextEncoder();
const cat = (...p: Uint8Array[]) => {
  const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of p) (o.set(x, i), (i += x.length));
  return o;
};
const hmac = async (k: Uint8Array, d: Uint8Array) =>
  new Uint8Array(await crypto.subtle.sign("HMAC", await crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), d));

/** a browser: its key pair and auth secret, and the decryption of an aes128gcm push body */
async function browser() {
  const kp = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  const auth = crypto.getRandomValues(new Uint8Array(16));
  const decrypt = async (body: Uint8Array) => {
    const salt = body.slice(0, 16);
    const rs = new DataView(body.buffer, body.byteOffset).getUint32(16);
    const idlen = body[20]!;
    const asPub = body.slice(21, 21 + idlen);
    const ct = body.slice(21 + idlen);
    const asKey = await crypto.subtle.importKey("raw", asPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const ecdh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: asKey }, kp.privateKey, 256));
    const ikm = await hmac(await hmac(auth, ecdh), cat(te.encode("WebPush: info\0"), pub, asPub, new Uint8Array([1])));
    const prk = await hmac(salt, ikm);
    const cek = (await hmac(prk, te.encode("Content-Encoding: aes128gcm\0\x01"))).slice(0, 16);
    const nonce = (await hmac(prk, te.encode("Content-Encoding: nonce\0\x01"))).slice(0, 12);
    const k = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]);
    const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, k, ct));
    expect(pt[pt.length - 1]).toBe(2); // the last (only) record
    return { rs, idlen, text: new TextDecoder().decode(pt.slice(0, -1)) };
  };
  return { keys: { p256dh: b64u(pub), auth: b64u(auth) }, decrypt };
}

async function vapidKey() {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  return JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey));
}

describe("webpush", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    resetBreakers();
  });

  it("encrypts so that only the browser opens it (RFC 8291, aes128gcm)", async () => {
    const b = await browser();
    const body = await encrypt(b.keys, te.encode(JSON.stringify({ t: "approval", kind: "unlock", device: "my-pc" })));
    const out = await b.decrypt(body);
    expect(out.rs).toBe(4096);
    expect(out.idlen).toBe(65);
    expect(JSON.parse(out.text)).toEqual({ t: "approval", kind: "unlock", device: "my-pc" });
    // another browser cannot open it
    const other = await browser();
    await expect(other.decrypt(body)).rejects.toThrow();
  });

  it("signs a VAPID JWT for the push service's origin that verifies with the public key", async () => {
    const v = vapidOf(await vapidKey())!;
    const h = await vapidAuth(v, "https://fcm.googleapis.com/fcm/send/abc", "https://vault.example.com", 1_700_000_000_000);
    const m = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(h)!;
    expect(m).not.toBeNull();
    const claims = JSON.parse(new TextDecoder().decode(unb64u(m[2]!)));
    expect(claims).toEqual({ aud: "https://fcm.googleapis.com", exp: 1_700_000_000 + 12 * 3600, sub: "https://vault.example.com" });
    const pub = await crypto.subtle.importKey("raw", unb64u(m[4]!), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64u(m[3]!), te.encode(`${m[1]}.${m[2]}`))).toBe(true);
  });

  it("takes only https endpoints on known push services and well-formed keys", async () => {
    expect(endpointOk("https://fcm.googleapis.com/fcm/send/x")).toBe(true);
    expect(endpointOk("https://updates.push.services.mozilla.com/wpush/v2/x")).toBe(true);
    expect(endpointOk("https://web.push.apple.com/QH")).toBe(true);
    expect(endpointOk("https://wns2-par02p.notify.windows.com/w/?token=x")).toBe(true);
    for (const bad of ["http://fcm.googleapis.com/x", "https://evil.example/x", "https://fcm.googleapis.com.evil.example/x", "https://fcm.googleapis.com:8443/x", "https://u@fcm.googleapis.com/x", "https://169.254.169.254/x", 42])
      expect(endpointOk(bad)).toBe(false);
    const b = await browser();
    expect(keysOk(b.keys)).toBe(true);
    expect(keysOk({ p256dh: b.keys.p256dh, auth: b64u(new Uint8Array(15)) })).toBe(false);
    expect(keysOk({ p256dh: b64u(new Uint8Array(65)), auth: b.keys.auth })).toBe(false); // not an uncompressed point
    expect(vapidOf(undefined)).toBeNull();
    expect(vapidOf('{"kty":"EC","crv":"P-256","x":"a","y":"b"}')).toBeNull(); // no private part
  });

  it("sends to the account's subscriptions, removes a gone one, and sends nothing without VAPID_KEY", async () => {
    const b1 = await browser();
    const b2 = await browser();
    const rows = [
      { id: "s1", endpoint: "https://fcm.googleapis.com/fcm/send/one", ...b1.keys },
      { id: "s2", endpoint: "https://updates.push.services.mozilla.com/wpush/v2/two", ...b2.keys },
    ];
    const ran: { sql: string; args: unknown[] }[] = [];
    const db = {
      prepare: (sql: string) => ({
        bind: (...args: unknown[]) => ({
          all: async () => ({ results: rows }),
          run: async () => (ran.push({ sql, args }), { meta: { changes: 1 } }),
        }),
      }),
    } as unknown as D1Database;
    const seen: { url: string; headers: Headers; body: Uint8Array }[] = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      seen.push({ url, headers: new Headers(init?.headers), body: new Uint8Array(init?.body as Uint8Array) });
      return new Response(null, { status: url.includes("two") ? 410 : 201 });
    });
    const v = vapidOf(await vapidKey());
    const r = await pushAccount(db, v, "acc", { t: "approval", kind: "fill", device: "laptop" }, "https://vault.example.com");
    expect(r).toEqual({ sent: 1, gone: 1, failed: 0 });
    expect(seen.map((s) => s.url).sort()).toEqual(rows.map((x) => x.endpoint).sort());
    for (const s of seen) {
      expect(s.headers.get("content-encoding")).toBe("aes128gcm");
      expect(s.headers.get("ttl")).toBe("300");
      expect(s.headers.get("authorization")).toMatch(/^vapid t=/);
    }
    const one = seen.find((s) => s.url.includes("one"))!;
    expect(JSON.parse((await b1.decrypt(one.body)).text)).toEqual({ t: "approval", kind: "fill", device: "laptop" });
    expect(ran.some((x) => x.sql.startsWith("DELETE FROM push_sub") && x.args[0] === "s2")).toBe(true);
    // no key: nothing sent
    seen.length = 0;
    expect(await pushAccount(db, null, "acc", {}, "x")).toEqual({ sent: 0, gone: 0, failed: 0 });
    expect(seen).toEqual([]);
  });
});
