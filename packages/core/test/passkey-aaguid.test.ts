// #2547: CAP SECURITY's own AAGUID (not all zeros), the same in every authenticator the vault ships.
import { readFileSync } from "node:fs";
import { verifyRegistrationResponse } from "@simplewebauthn/server";
import { describe, expect, it } from "vitest";
import { AAGUID, AAGUID_HEX, createPasskey, fromB64url, toB64url, utf8 } from "../src/index.ts";

const root = new URL("../../../", import.meta.url);
const read = (p: string) => readFileSync(new URL(p, root), "utf8");
const uuid = `${AAGUID_HEX.slice(0, 8)}-${AAGUID_HEX.slice(8, 12)}-${AAGUID_HEX.slice(12, 16)}-${AAGUID_HEX.slice(16, 20)}-${AAGUID_HEX.slice(20)}`;
const bytesOf = (src: string) => [...src.matchAll(/0x([0-9a-f]{2})/gi)].map((m) => m[1]!.toLowerCase()).join("");

describe("AAGUID", () => {
  it("is a fixed UUID v4, not all zeros", () => {
    expect(AAGUID_HEX).toMatch(/^[0-9a-f]{32}$/);
    expect(AAGUID_HEX).not.toBe("0".repeat(32));
    expect(AAGUID_HEX[12]).toBe("4");                 // version 4
    expect("89ab").toContain(AAGUID_HEX[16]);          // RFC 4122 variant
    expect(Buffer.from(AAGUID).toString("hex")).toBe(AAGUID_HEX);
  });

  it("a new passkey carries it (read back by an independent verifier) and is still 'none' attestation", async () => {
    const challenge = toB64url(crypto.getRandomValues(new Uint8Array(32)));
    const made = await createPasskey({ origin: "https://accounts.example.com", rpId: "example.com", challenge, userHandle: toB64url(utf8("u")), userName: "u", userDisplayName: "u", algs: [-7] });
    const reg = await verifyRegistrationResponse({ response: made.response as never, expectedChallenge: challenge, expectedOrigin: "https://accounts.example.com", expectedRPID: "example.com", requireUserVerification: true });
    expect(reg.verified).toBe(true);
    expect(reg.registrationInfo!.aaguid).toBe(uuid);
    expect(reg.registrationInfo!.fmt).toBe("none");
    const ad = fromB64url((made.response as { response: { authenticatorData: string } }).response.authenticatorData);
    expect(Buffer.from(ad.subarray(37, 53)).toString("hex")).toBe(AAGUID_HEX);
  });

  it("the desktop (Windows plugin and its app side) and Android use the same value", () => {
    expect(read("apps/desktop/src/ospasskey.mjs")).toContain(`Buffer.from("${AAGUID_HEX}", "hex")`);
    const cpp = read("apps/desktop/native/passkey-plugin/plugin.cpp");
    const k = /static const BYTE kAaguid\[16\] = \{([^}]*)\}/.exec(cpp);
    expect(k && bytesOf(k[1]!)).toBe(AAGUID_HEX);
    expect(cpp).toContain("v.insert(v.end(), kAaguid, kAaguid + 16);");
    const java = read("apps/android/app/src/main/java/com/caplogue/capsecurity/Passkey.java");
    const j = /static final byte\[\] AAGUID = \{([^}]*)\}/.exec(java);
    expect(j && bytesOf(j[1]!)).toBe(AAGUID_HEX);
  });
});
