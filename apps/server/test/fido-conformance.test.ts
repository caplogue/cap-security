// #5715 (申請:fidocert): the FIDO2 conformance API (src/fido/conformance.ts). The Worker runs in-process on
// node:sqlite (test/sqlite-d1.ts) with a software authenticator (test/fido-authenticator.ts) that registers in
// every attestation format under a test CA, and a test MDS that serves BLOBs signed under a test MDS root.
// Off (FIDO_CONFORMANCE unset): the four calls answer 404. On: each format registers and signs in; a bad
// BLOB, an unlisted or compromised model, a replayed challenge, a wrong origin, a missing UV, a counter that
// does not grow and a wrong userHandle are refused.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import worker from "../src/index.ts";
import { sqliteD1 } from "./sqlite-d1.ts";
import { AAGUIDS, b64u, FORMATS, makeCa, SoftAuthenticator, type Format } from "./fido-authenticator.ts";

const ORIGIN = "https://fido.example.test";
const MDS = "https://mds.example.test";
type Json = Record<string, any>;

let auth: SoftAuthenticator;
const blobs = new Map<string, string>(); // path on the test MDS -> BLOB
const realFetch = globalThis.fetch;

function server(vars: Record<string, string>) {
  const store = sqliteD1();
  const env = { DB: store.D1, PEPPER: "ab".repeat(32), SIGNUP: "open", PUBLIC_ORIGIN: ORIGIN, ...vars } as never;
  const call = async (path: string, body: unknown, method = "POST") => {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/fido2${path}`, { method, headers: { "content-type": "application/json", "cf-connecting-ip": "10.91.0.1" }, body: method === "POST" ? JSON.stringify(body) : undefined }),
      env,
      { waitUntil() {}, passThroughOnException() {} } as never,
    );
    return { status: res.status, body: (await res.json().catch(() => ({}))) as Json };
  };
  return { store, call };
}

let on: ReturnType<typeof server>;
const onVars = (blob: string) => ({
  FIDO_CONFORMANCE: "1",
  FIDO_CONFORMANCE_MDS: `${MDS}/${blob}`,
  FIDO_CONFORMANCE_MDS_ROOT: auth.mdsRoot.cert.toString("pem"),
  FIDO_CONFORMANCE_ROOTS: JSON.stringify({ apple: [auth.ca.cert.toString("pem")] }),
});

beforeAll(async () => {
  auth = await SoftAuthenticator.create();
  blobs.set("/good", await auth.blob(1));
  blobs.set("/no-tpm", await auth.blob(2, { omit: ["tpm"] }));
  blobs.set("/bad-packed", await auth.blob(3, { compromised: ["packed"] }));
  // signed by a key whose certificate is not under the MDS root
  const stranger = await makeCa("Not The MDS Root");
  blobs.set("/forged", await auth.blob(4, { signer: stranger }));
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.origin === MDS) {
      const b = blobs.get(url.pathname);
      return b ? new Response(b, { status: 200 }) : new Response("nope", { status: 404 });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  on = server(onVars("good"));
});
afterAll(() => void (globalThis.fetch = realFetch));

async function registerWith(s: ReturnType<typeof server>, format: Format, username: string, opts: { uv?: boolean; uvRequired?: boolean; aaguid?: string; origin?: string } = {}) {
  const o = await s.call("/attestation/options", {
    username,
    displayName: `Test ${username}`,
    authenticatorSelection: { requireResidentKey: false, userVerification: opts.uvRequired ? "required" : "preferred" },
    attestation: "direct",
  });
  expect(o.status).toBe(200);
  expect(o.body.status).toBe("ok");
  const cred = await auth.register(format, o.body as never, opts.origin ?? ORIGIN, { uv: opts.uv, aaguid: opts.aaguid });
  return { options: o.body, cred, result: await s.call("/attestation/result", cred) };
}

async function signIn(s: ReturnType<typeof server>, username: string, credId: string, opts: { uv?: boolean; uvRequired?: boolean; counter?: number; userHandle?: string | null } = {}) {
  const o = await s.call("/assertion/options", { username, userVerification: opts.uvRequired ? "required" : "preferred" });
  expect(o.body.status).toBe("ok");
  const a = await auth.assert(credId, o.body as never, ORIGIN, opts);
  return { options: o.body, result: await s.call("/assertion/result", a) };
}

describe("FIDO2 conformance API (#5715)", () => {
  it("is closed (404) without FIDO_CONFORMANCE=1, and only POST answers when open", async () => {
    for (const vars of [{}, { FIDO_CONFORMANCE: "0" }, { FIDO_CONFORMANCE: "true" }]) {
      const off = server(vars);
      for (const p of ["/attestation/options", "/attestation/result", "/assertion/options", "/assertion/result"]) {
        const r = await off.call(p, { username: "x", displayName: "x" });
        expect(r.status, `${JSON.stringify(vars)} ${p}`).toBe(404);
      }
      // nothing of it was written to the database
      expect(off.store.rows("SELECT name FROM sqlite_master WHERE name LIKE 'fido_conf_%'")).toEqual([]);
    }
    expect((await on.call("/attestation/options", null, "GET")).status).toBe(404);
  });

  it("attestation/options answers in the transport binding's shape", async () => {
    const o = await on.call("/attestation/options", {
      username: "shape@example.test",
      displayName: "Shape",
      authenticatorSelection: { residentKey: "required", authenticatorAttachment: "cross-platform", userVerification: "required" },
      attestation: "direct",
      extensions: { credProps: true },
    });
    expect(o.status).toBe(200);
    const b = o.body;
    expect(b.status).toBe("ok");
    expect(b.errorMessage).toBe("");
    expect(b.rp).toEqual({ name: expect.any(String), id: "fido.example.test" });
    expect(b.user).toEqual({ id: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/), name: "shape@example.test", displayName: "Shape" });
    expect(b.challenge).toMatch(/^[A-Za-z0-9_-]{32,}$/);
    expect(b.pubKeyCredParams.map((p: Json) => p.alg)).toEqual([-7, -8, -35, -36, -37, -38, -39, -257, -258, -259, -65535]);
    expect(b.authenticatorSelection).toMatchObject({ residentKey: "required", requireResidentKey: true, authenticatorAttachment: "cross-platform", userVerification: "required" });
    expect(b.attestation).toBe("direct");
    expect(b.extensions).toMatchObject({ credProps: true });
    expect(b.excludeCredentials).toEqual([]);
    // the same user keeps the same id
    const again = await on.call("/attestation/options", { username: "shape@example.test", displayName: "Shape" });
    expect(again.body.user.id).toBe(b.user.id);
    expect((await on.call("/attestation/options", { displayName: "no name" })).body).toEqual({ status: "failed", errorMessage: expect.any(String) });
  });

  for (const format of FORMATS) {
    it(`registers and signs in with "${format}" attestation (checked, and against the MDS)`, async () => {
      const user = `${format}@example.test`;
      const { cred, result } = await registerWith(on, format, user);
      expect(result.body, JSON.stringify(result.body)).toEqual({ status: "ok", errorMessage: "" });
      const row = on.store.rows<{ fmt: string; aaguid: string; counter: number }>("SELECT fmt, aaguid, counter FROM fido_conf_credential WHERE id = ?", cred.id)[0]!;
      expect(row).toEqual({ fmt: format === "packed-self" ? "packed" : format, aaguid: AAGUIDS[format], counter: 0 });
      // the registered credential is excluded from a new registration, allowed in sign-in
      const o = await on.call("/attestation/options", { username: user, displayName: user });
      expect(o.body.excludeCredentials.map((x: Json) => x.id)).toEqual([cred.id]);
      const s = await signIn(on, user, cred.id);
      expect(s.options.allowCredentials.map((x: Json) => x.id)).toEqual([cred.id]);
      expect(s.options.rpId).toBe("fido.example.test");
      expect(s.result.body, JSON.stringify(s.result.body)).toEqual({ status: "ok", errorMessage: "" });
      expect(on.store.rows<{ counter: number }>("SELECT counter FROM fido_conf_credential WHERE id = ?", cred.id)[0]!.counter).toBe(1);
    });
  }

  it("refuses an attested model that the MDS does not list, one it reports compromised, and an attested format without an AAGUID", async () => {
    const noTpm = server(onVars("no-tpm"));
    expect((await registerWith(noTpm, "tpm", "tpm-unlisted@example.test")).result.body).toEqual({ status: "failed", errorMessage: expect.stringMatching(/no metadata statement/) });
    expect((await registerWith(noTpm, "packed", "packed-listed@example.test")).result.body.status).toBe("ok");
    const bad = server(onVars("bad-packed"));
    expect((await registerWith(bad, "packed", "packed-bad@example.test")).result.body).toEqual({ status: "failed", errorMessage: expect.stringMatching(/compromised/) });
    const packedNoAaguid = await registerWith(server(onVars("good")), "packed", "packed-zero@example.test", { aaguid: AAGUIDS.none });
    expect(packedNoAaguid.result.body.status).toBe("failed");
  });

  it("keeps nothing from a BLOB whose signature does not chain to the MDS root: every attested model is unknown", async () => {
    const forged = server(onVars("forged"));
    for (const f of ["packed", "tpm"] as Format[]) {
      expect((await registerWith(forged, f, `${f}-forged@example.test`)).result.body).toEqual({ status: "failed", errorMessage: expect.stringMatching(/no metadata statement/) });
    }
    // android-key without its statement falls back to Google's roots: refused there already
    expect((await registerWith(forged, "android-key", "android-key-forged@example.test")).result.body.status).toBe("failed")
    // "none" proves no model: it still registers
    expect((await registerWith(forged, "none", "none-forged@example.test")).result.body.status).toBe("ok");
  });

  it("refuses a replayed or unknown challenge, a wrong origin, a missing UV when required, a bad signature", async () => {
    const { cred } = await registerWith(on, "packed", "neg@example.test");
    // replay the very same registration: its challenge was used
    expect((await on.call("/attestation/result", cred)).body).toEqual({ status: "failed", errorMessage: expect.stringMatching(/challenge/) });
    // a challenge the server never gave
    const stray = await auth.register("none", { challenge: b64u(new Uint8Array(32)), rp: {}, user: { id: "AAAA" } }, ORIGIN);
    expect((await on.call("/attestation/result", stray)).body.errorMessage).toMatch(/challenge/);
    expect((await registerWith(on, "packed", "origin@example.test", { origin: "https://evil.example.test" })).result.body.status).toBe("failed");
    expect((await registerWith(on, "packed", "uv@example.test", { uv: false, uvRequired: true })).result.body.status).toBe("failed");
    expect((await registerWith(on, "packed", "uv-ok@example.test", { uv: false })).result.body.status).toBe("ok");
    // assertion with a tampered signature
    const o = await on.call("/assertion/options", { username: "neg@example.test" });
    const a = await auth.assert(cred.id, o.body as never, ORIGIN);
    const sig = Buffer.from(a.response.signature, "base64url");
    sig[sig.length - 1] ^= 1;
    expect((await on.call("/assertion/result", { ...a, response: { ...a.response, signature: sig.toString("base64url") } })).body.status).toBe("failed");
  });

  it("assertion: UV when required, a counter that only grows, the right userHandle, a credential of the user asked for", async () => {
    const { cred } = await registerWith(on, "packed", "ass@example.test");
    expect((await signIn(on, "ass@example.test", cred.id, { uv: false, uvRequired: true })).result.body.status).toBe("failed");
    expect((await signIn(on, "ass@example.test", cred.id, { uv: false })).result.body.status).toBe("ok");
    expect((await signIn(on, "ass@example.test", cred.id, { counter: 5 })).result.body.status).toBe("ok");
    expect((await signIn(on, "ass@example.test", cred.id, { counter: 5 })).result.body).toEqual({ status: "failed", errorMessage: expect.stringMatching(/counter/i) });
    expect((await signIn(on, "ass@example.test", cred.id, { counter: 3 })).result.body.status).toBe("failed");
    expect((await signIn(on, "ass@example.test", cred.id, { userHandle: b64u(new Uint8Array(32)) })).result.body).toEqual({ status: "failed", errorMessage: "userHandle does not match" });
    // another user's options cannot be answered with this credential
    const other = await registerWith(on, "none", "other@example.test");
    const o = await on.call("/assertion/options", { username: "other@example.test" });
    const a = await auth.assert(cred.id, o.body as never, ORIGIN);
    expect((await on.call("/assertion/result", a)).body).toEqual({ status: "failed", errorMessage: "credential not allowed" });
    expect(other.result.body.status).toBe("ok");
    // a user with no credentials, and a discoverable sign-in (no username: empty allowCredentials)
    expect((await on.call("/assertion/options", { username: "nobody@example.test" })).body.status).toBe("failed");
    const d = await on.call("/assertion/options", { userVerification: "required" });
    expect(d.body).toMatchObject({ status: "ok", allowCredentials: [], userVerification: "required" });
    expect((await on.call("/assertion/result", await auth.assert(cred.id, d.body as never, ORIGIN, { counter: 9 }))).body.status).toBe("ok");
  });
});
