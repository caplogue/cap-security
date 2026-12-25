// #3396: opening the vault with its own passkey from the extension.
// - the button is offered only where it can work (Chrome 122+; not Firefox, not Safari)
// - what goes on to the server is the assertion alone: PRF results in the credential are dropped
// - the unlock window may ask the background three things and nothing else
import { describe, expect, it } from "vitest";
import { assertionOf, isPrf, PASSKEY_UNLOCK_MIN_CHROME, passkeyUnlockSupported } from "../src/unlock-support.ts";
import { parseEnvelope, UNLOCK_WINDOW_OPS } from "../src/protocol.ts";

const CHROME = (v: number) => `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${v}.0.0.0 Safari/537.36`;
const EXT = "chrome-extension://mgipikagniedamdegmgdjlkiiffoikae/";

describe("where the passkey button is shown (#3396)", () => {
  it("Chrome 122 and later (Edge too): yes; Chrome 121 and before: no", () => {
    expect(PASSKEY_UNLOCK_MIN_CHROME).toBe(122);
    expect(passkeyUnlockSupported(EXT, CHROME(122))).toBe(true);
    expect(passkeyUnlockSupported(EXT, CHROME(143))).toBe(true);
    expect(passkeyUnlockSupported(EXT, `${CHROME(131)} Edg/131.0.0.0`)).toBe(true);
    expect(passkeyUnlockSupported(EXT, CHROME(121))).toBe(false);
    expect(passkeyUnlockSupported(EXT, CHROME(120))).toBe(false);
    expect(passkeyUnlockSupported(EXT, "")).toBe(false);
  });
  it("Firefox (any version: each install has its own origin, no server can list it) and Safari: no", () => {
    const FX = (v: number) => `Mozilla/5.0 (X11; Linux x86_64; rv:${v}.0) Gecko/20100101 Firefox/${v}.0`;
    for (const v of [128, 149, 150, 160]) expect(passkeyUnlockSupported("moz-extension://0d1c2b3a-1111-4222-8333-444455556666/", FX(v))).toBe(false);
    expect(passkeyUnlockSupported("safari-web-extension://ABCDEF12-3456-7890-ABCD-EF1234567890/", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15")).toBe(false);
    // a Chrome user agent does not make another kind of extension origin pass
    expect(passkeyUnlockSupported("moz-extension://0d1c2b3a-1111-4222-8333-444455556666/", CHROME(140))).toBe(false);
  });
});

describe("what the unlock window may send (#3396)", () => {
  const assertion = { id: "Y3JlZA", rawId: "Y3JlZA", type: "public-key", response: { clientDataJSON: "eyJ0IjoxfQ", authenticatorData: "YXV0aA", signature: "c2ln" } };
  const prf = "A".repeat(43);

  it("the assertion is rebuilt field by field: PRF results and anything else in it are dropped", () => {
    const withPrf = { ...assertion, authenticatorAttachment: "platform", clientExtensionResults: { prf: { results: { first: "c2VjcmV0LXByZi1vdXRwdXQ" } } }, extra: "x", response: { ...assertion.response, userHandle: "dXNlcg", prf: "c2VjcmV0" } };
    const a = assertionOf(withPrf)!;
    expect(a).toEqual({ ...assertion, response: { ...assertion.response, userHandle: "dXNlcg" }, clientExtensionResults: {} });
    expect(JSON.stringify(a)).not.toMatch(/prf|c2VjcmV0/);
    for (const bad of [null, "x", {}, { ...assertion, type: "password" }, { ...assertion, id: "" }, { ...assertion, id: "a b" }, { ...assertion, response: null }, { ...assertion, response: { ...assertion.response, signature: 1 } }, { ...assertion, response: { ...assertion.response, userHandle: "" } }, { ...assertion, id: "A".repeat(1401) }])
      expect(assertionOf(bad)).toBeNull();
  });

  it("pkUnlock is parsed only in its exact shape; the PRF output is 32 bytes of base64url", () => {
    expect(isPrf(prf)).toBe(true);
    for (const bad of ["", "A".repeat(42), "A".repeat(44), "A".repeat(42) + "+", 1, null, undefined]) expect(isPrf(bad)).toBe(false);
    const env = (req: unknown) => parseEnvelope({ seq: 1, req });
    expect(env({ op: "pkUnlock", challengeId: "ch1", credential: assertion, prf })?.req).toEqual({ op: "pkUnlock", challengeId: "ch1", credential: { ...assertion, clientExtensionResults: {} }, prf });
    expect(env({ op: "pkUnlockOpen" })?.req).toEqual({ op: "pkUnlockOpen" });
    expect(env({ op: "pkUnlockOptions" })?.req).toEqual({ op: "pkUnlockOptions" });
    for (const bad of [
      { op: "pkUnlock", challengeId: "", credential: assertion, prf },
      { op: "pkUnlock", challengeId: "ch1", credential: assertion, prf: "short" },
      { op: "pkUnlock", challengeId: "ch1", credential: { ...assertion, type: "x" }, prf },
      { op: "pkUnlock", challengeId: "ch1", credential: assertion, prf, password: "x" },
      { op: "pkUnlock", challengeId: "ch1", prf },
      { op: "pkUnlockOpen", id: "x" },
      { op: "pkUnlockOptions", email: "someone@example.test" },
    ])
      expect(env(bad)).toBeNull();
  });

  it("the unlock window may ask for the state, the options and the unlock: no secret, no fill, no master password", () => {
    expect([...UNLOCK_WINDOW_OPS].sort()).toEqual(["pkUnlock", "pkUnlockOptions", "state"]);
    for (const op of ["secret", "fill", "unlock", "page", "search", "create", "pkDecide", "lock"]) expect(UNLOCK_WINDOW_OPS).not.toContain(op);
  });
});
