// The vault's software authenticator against an independent WebAuthn verifier.
import { verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import { describe, expect, it } from "vitest";
import { allowedRpId, cborEncode, createPasskey, fromB64url, getAssertion, rawToDer, toB64url, utf8 } from "../src/index.ts";

const origin = "https://login.example.com";
const rpId = "example.com";
const challenge = () => toB64url(crypto.getRandomValues(new Uint8Array(32)));

describe("site passkeys", () => {
  it("a registration and later sign-ins verify with @simplewebauthn/server", async () => {
    const regChallenge = challenge();
    const made = await createPasskey({
      origin, rpId, challenge: regChallenge, userHandle: toB64url(utf8("user-123")), userName: "me@example.com", userDisplayName: "Me", algs: [-8, -7, -257],
    });
    const reg = await verifyRegistrationResponse({
      response: made.response as never, expectedChallenge: regChallenge, expectedOrigin: origin, expectedRPID: rpId, requireUserVerification: true,
    });
    expect(reg.verified).toBe(true);
    const cred = reg.registrationInfo!.credential;
    expect(cred.id).toBe(made.stored.credentialId);
    expect(reg.registrationInfo!.fmt).toBe("none");

    for (let n = 0; n < 2; n++) {
      const c = challenge();
      const a = await getAssertion(made.stored, { origin, rpId, challenge: c });
      const v = await verifyAuthenticationResponse({
        response: a as never, expectedChallenge: c, expectedOrigin: origin, expectedRPID: rpId,
        credential: { id: cred.id, publicKey: cred.publicKey, counter: cred.counter }, requireUserVerification: true,
      });
      expect(v.verified).toBe(true);
      expect(a.response.userHandle).toBe(toB64url(utf8("user-123")));
    }
  });

  it("a signature for one site does not verify for another, and the authenticator refuses a foreign rpId", async () => {
    const made = await createPasskey({ origin, rpId, challenge: challenge(), userHandle: "dQ", userName: "u", userDisplayName: "u", algs: [-7] });
    const reg = await verifyRegistrationResponse({ response: made.response as never, expectedChallenge: () => true, expectedOrigin: origin, expectedRPID: rpId });
    const cred = reg.registrationInfo!.credential;
    await expect(getAssertion(made.stored, { origin: "https://evil.example.net", rpId: "evil.example.net", challenge: challenge() })).rejects.toThrow("another site");
    // a phishing origin with the right rpId still fails at the relying party (origin is signed)
    const c = challenge();
    const a = await getAssertion(made.stored, { origin: "https://examp1e.com", rpId, challenge: c });
    await expect(
      verifyAuthenticationResponse({ response: a as never, expectedChallenge: c, expectedOrigin: origin, expectedRPID: rpId, credential: { id: cred.id, publicKey: cred.publicKey, counter: 0 } }),
    ).rejects.toThrow(/origin/i);
  });

  it("refuses sites that do not accept ES256", async () => {
    await expect(createPasskey({ origin, rpId, challenge: challenge(), userHandle: "dQ", userName: "u", userDisplayName: "u", algs: [-257] })).rejects.toThrow("ES256");
  });

  it("decides the rpId from the tab's origin, never wider than the registrable domain", () => {
    expect(allowedRpId("https://login.example.com", undefined, "example.com")).toBe("login.example.com");
    expect(allowedRpId("https://login.example.com", "example.com", "example.com")).toBe("example.com");
    expect(allowedRpId("https://login.example.com", "EXAMPLE.com.", "example.com")).toBe("example.com");
    expect(allowedRpId("https://login.example.com", "other.com", "example.com")).toBeNull();
    expect(allowedRpId("https://login.example.com", "com", "example.com")).toBeNull();
    expect(allowedRpId("https://a.shop.example.co.uk", "co.uk", "example.co.uk")).toBeNull();
    expect(allowedRpId("https://notexample.com", "example.com", "notexample.com")).toBeNull();
    expect(allowedRpId("http://example.com", undefined, "example.com")).toBeNull();
    expect(allowedRpId("http://localhost:8080", undefined, null)).toBe("localhost");
    expect(allowedRpId("https://192.168.0.1", undefined, null)).toBeNull();
    expect(allowedRpId("not a url", undefined, null)).toBeNull();
  });

  it("CBOR and DER encodings", () => {
    expect(toB64url(cborEncode(new Map([[1, 2], [3, -7]])))).toBe(toB64url(Uint8Array.of(0xa2, 0x01, 0x02, 0x03, 0x26)));
    expect(cborEncode("fmt")).toEqual(Uint8Array.of(0x63, 0x66, 0x6d, 0x74));
    expect(cborEncode(new Uint8Array(300)).subarray(0, 3)).toEqual(Uint8Array.of(0x59, 0x01, 0x2c));
    const raw = new Uint8Array(64);
    raw[0] = 0x80;
    raw[63] = 1;
    const der = rawToDer(raw);
    expect(der[0]).toBe(0x30);
    expect(der[3]).toBe(33); // leading 0x00 added for a high bit
    expect(fromB64url(toB64url(der))).toEqual(der);
  });
});
