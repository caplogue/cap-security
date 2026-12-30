// #3646: the Android app's notifications through FCM. The payload is encrypted to the app as to a browser
// (decrypted here the way the app's Push.java does), FCM gets only the ciphertext, the OAuth assertion verifies
// with the service account's key, an unregistered token is removed, and nothing is sent without FCM_SA.
import { afterEach, describe, expect, it, vi } from "vitest";
import { b64u, unb64u } from "../src/webpush.ts";
import { assertion, fcmOf, fcmTokenOk, pushApps, resetFcmToken } from "../src/fcm.ts";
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

async function serviceAccount() {
  const kp = (await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey("pkcs8", kp.privateKey)) as ArrayBuffer);
  let bin = "";
  for (const x of der) bin += String.fromCharCode(x);
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(bin).replace(/(.{64})/g, "$1\n")}\n-----END PRIVATE KEY-----\n`;
  return { json: JSON.stringify({ type: "service_account", project_id: "cap-security-test", client_email: "push@cap-security-test.iam.gserviceaccount.com", private_key: pem }), pub: kp.publicKey };
}

describe("fcm", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    resetBreakers();
    resetFcmToken();
  });

  it("reads the service account, refuses malformed ones, and checks tokens", async () => {
    const sa = await serviceAccount();
    const a = fcmOf(sa.json)!;
    expect(a.project).toBe("cap-security-test");
    expect(a.pkcs8.length).toBeGreaterThan(1000);
    expect(fcmOf(undefined)).toBeNull();
    expect(fcmOf("{}")).toBeNull();
    expect(fcmOf(JSON.stringify({ project_id: "x/../y", client_email: "a@b", private_key: "k" }))).toBeNull();
    expect(fcmTokenOk("dGVzdA:APA91bH-abc_def0123456789")).toBe(true);
    for (const bad of ["short", "has space in it 0123456789", "a/b0123456789012345678901", 7]) expect(fcmTokenOk(bad)).toBe(false);
  });

  it("signs the OAuth assertion (RFC 7523) with the service account's key", async () => {
    const sa = await serviceAccount();
    const jwt = await assertion(fcmOf(sa.json)!, 1_700_000_000_000);
    const [h, c, sig] = jwt.split(".") as [string, string, string];
    expect(JSON.parse(new TextDecoder().decode(unb64u(h)))).toEqual({ alg: "RS256", typ: "JWT" });
    expect(JSON.parse(new TextDecoder().decode(unb64u(c)))).toEqual({
      iss: "push@cap-security-test.iam.gserviceaccount.com",
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      iat: 1_700_000_000,
      exp: 1_700_003_600,
    });
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", sa.pub, unb64u(sig), te.encode(`${h}.${c}`))).toBe(true);
  });

  it("sends only the ciphertext to FCM, removes an unregistered app, and sends nothing without FCM_SA", async () => {
    const sa = await serviceAccount();
    const a1 = await browser();
    const a2 = await browser();
    const rows = [
      { id: "p1", fcm_token: "tok-one-0123456789abcdef", ...a1.keys },
      { id: "p2", fcm_token: "tok-two-0123456789abcdef", ...a2.keys },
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
    const seen: { url: string; headers: Headers; body: string }[] = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      const body = String(init?.body ?? "");
      seen.push({ url, headers: new Headers(init?.headers), body });
      if (url === "https://oauth2.googleapis.com/token") return Response.json({ access_token: "ya29.test", expires_in: 3599 });
      if (body.includes("tok-two")) return Response.json({ error: { status: "NOT_FOUND", details: [{ errorCode: "UNREGISTERED" }] } }, { status: 404 });
      return Response.json({ name: "projects/cap-security-test/messages/1" });
    });
    const msg = { t: "approval", kind: "unlock", device: "my-pc" };
    const r = await pushApps(db, fcmOf(sa.json), "acc", msg);
    expect(r).toEqual({ sent: 1, gone: 1, failed: 0 });
    const token = seen.filter((s) => s.url.includes("oauth2"));
    expect(token).toHaveLength(1);
    expect(new URLSearchParams(token[0]!.body).get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const sends = seen.filter((s) => s.url === "https://fcm.googleapis.com/v1/projects/cap-security-test/messages:send");
    expect(sends).toHaveLength(2);
    for (const s of sends) {
      expect(s.headers.get("authorization")).toBe("Bearer ya29.test");
      // nothing readable for Google: no kind, no computer's name
      expect(s.body).not.toContain("my-pc");
      expect(s.body).not.toContain("unlock");
    }
    const one = JSON.parse(sends.find((s) => s.body.includes("tok-one"))!.body);
    expect(one.message.android).toEqual({ priority: "HIGH", ttl: "300s" });
    expect(Object.keys(one.message)).toEqual(["token", "data", "android"]);
    expect(Object.keys(one.message.data)).toEqual(["p"]);
    expect(JSON.parse((await a1.decrypt(unb64u(one.message.data.p))).text)).toEqual(msg);
    await expect(a2.decrypt(unb64u(one.message.data.p))).rejects.toThrow();
    expect(ran.some((x) => x.sql.startsWith("DELETE FROM push_app") && x.args[0] === "p2")).toBe(true);
    // the access token is reused within its hour
    seen.length = 0;
    await pushApps(db, fcmOf(sa.json), "acc", msg);
    expect(seen.filter((s) => s.url.includes("oauth2"))).toHaveLength(0);
    // no service account: nothing sent
    seen.length = 0;
    expect(await pushApps(db, null, "acc", msg)).toEqual({ sent: 0, gone: 0, failed: 0 });
    expect(seen).toEqual([]);
    void b64u;
  });
});
