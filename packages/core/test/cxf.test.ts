// #1670: Credential Exchange Format (CXF 1.0) import / export, and Bitwarden passkeys with keyValue.
// The sample files in test/vectors were made with node's crypto (throw-away test keys only).
import { readFileSync } from "node:fs";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import { describe, expect, it } from "vitest";
import {
  type ItemBody, type StoredPasskey, bitwardenCredentialId, buildExport, cborEncode, exportCxf, fromB64url, getAssertionWith, readImport, toB64url,
} from "../src/index.ts";

const vec = (name: string) => readFileSync(new URL(`./vectors/${name}`, import.meta.url), "utf8");

/** COSE EC2 public key from a JWK's x / y (what the site kept at registration). */
const cose = (x: string, y: string) => cborEncode(new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, fromB64url(x)], [-3, fromB64url(y)]]));

async function signsFor(pk: StoredPasskey, pub: { x: string; y: string }) {
  const origin = `https://${pk.rpId}`;
  const challenge = toB64url(crypto.getRandomValues(new Uint8Array(32)));
  const { assertion } = await getAssertionWith(pk, { origin, rpId: pk.rpId, challenge });
  const v = await verifyAuthenticationResponse({
    response: assertion as never, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: pk.rpId,
    credential: { id: pk.credentialId, publicKey: cose(pub.x, pub.y), counter: 0 }, requireUserVerification: true,
  });
  return v.verified;
}

describe("Credential Exchange Format (#1670)", () => {
  it("imports logins, passkeys (with PRF and largeBlob), TOTP and notes from the sample; reports what it leaves out", async () => {
    const r = await readImport(vec("cxf-sample.json"));
    expect(r.source).toBe("cxf");
    const shop = r.items.find((i) => i.body.title === "Shop")!.body;
    expect(shop).toMatchObject({ username: "me@example.com", password: "correct horse battery staple", url: "https://shop.example.com/login", favorite: true });
    expect(shop.totp).toMatch(/^otpauth:\/\/totp\/.*secret=JBSWY3DPEHPK3PXP/);
    expect(shop.notes).toContain("Shop notes");
    expect(shop.notes).toContain("Other URLs:\nhttps://m.shop.example.com");
    const pk = shop.passkey as StoredPasskey;
    const pub = JSON.parse(vec("cxf-sample.pub.json"));
    expect(pk).toMatchObject({ rpId: "shop.example.com", credentialId: pub.credentialId, userName: "me@example.com", userDisplayName: "Me", alg: -7 });
    expect(fromB64url(pk.prfSecret!)).toEqual(new Uint8Array(32).fill(7));
    expect(new TextDecoder().decode(fromB64url(pk.largeBlob!))).toBe("hello large blob ".repeat(20));
    // the Ed25519 passkey is not usable: the login comes along, the reason is listed
    const ed = r.items.find((i) => i.body.title === "Ed site")!.body;
    expect(ed.passkey).toBeUndefined();
    expect(ed.password).toBe("pw-ed");
    const reasons = r.partial.map((p) => `${p.where}: ${p.reason}`);
    expect(reasons.some((x) => x.startsWith("item 2 (Ed site)") && /ES256/.test(x))).toBe(true);
    expect(reasons.some((x) => x.startsWith("item 1 (Shop)") && /"credit-card"/.test(x))).toBe(true);
    expect(reasons.some((x) => x.startsWith("item 1 (Shop)") && /future-thing/.test(x))).toBe(true);
    expect(reasons.some((x) => x.startsWith("item 4 (Bad TOTP)") && /unknown algorithm/.test(x))).toBe(true);
    // a note-only item is a secure note; an item with only a card is not imported, with the reason
    expect(r.items.find((i) => i.body.title === "Wifi code")!.body).toMatchObject({ kind: "note", notes: "door code 1234" });
    expect(r.skipped).toEqual([{ where: "item 5 (Only a card)", reason: expect.stringMatching(/nothing/) }]);
    expect(reasons.some((x) => x.startsWith("item 5"))).toBe(false); // a skipped item is not also "left out"
  });

  it("the imported passkey's key signs a sign-in that verifies with the site's public key (@simplewebauthn/server)", async () => {
    const r = await readImport(vec("cxf-sample.json"));
    const pk = r.items.find((i) => i.body.title === "Shop")!.body.passkey as StoredPasskey;
    expect(await signsFor(pk, JSON.parse(vec("cxf-sample.pub.json")))).toBe(true);
    // the PRF secret came along: a site's PRF value is the hmac-secret of credWithUV
    const { assertion } = await getAssertionWith(pk, { origin: "https://shop.example.com", rpId: "shop.example.com", challenge: "AAAA" }, { prf: { eval: { first: "c2FsdA" } } });
    expect((assertion.clientExtensionResults as { prf?: { results?: { first: string } } }).prf?.results?.first).toBeTruthy();
  });

  it("CAP SECURITY → CXF → CAP SECURITY gives the same items", async () => {
    const first = await readImport(vec("cxf-sample.json"));
    const out = await buildExport(first.items, "cxf");
    expect(out.filename).toMatch(/\.cxf\.json$/);
    const doc = JSON.parse(out.text);
    expect(doc.version).toEqual({ major: 1, minor: 0 });
    expect(doc.exporterDisplayName).toBe("CAP SECURITY");
    const again = await readImport(out.text);
    expect(again.source).toBe("cxf");
    expect(again.skipped).toEqual([]);
    expect(again.partial).toEqual([]);
    const strip = (b: ItemBody) => {
      const { passkey, ...rest } = b as ItemBody & { passkey?: StoredPasskey };
      return { ...rest, ...(passkey ? { passkey: { ...passkey, created_at: 0 } } : {}) };
    };
    const norm = (b: ItemBody) => ({ ...strip(b), totp: typeof b.totp === "string" ? b.totp.replace(/^otpauth:\/\/totp\/[^?]*/, "") : undefined });
    expect(again.items.map((i) => norm(i.body))).toEqual(first.items.map((i) => norm(i.body)));
  });

  it("export leaves out cards and addresses and lists them", async () => {
    const { text, left } = await exportCxf([
      { body: { title: "Login", url: "https://a.example", username: "a", password: "p" } },
      { body: { title: "Visa", kind: "card", card_number: "4111111111111111" } },
    ]);
    expect(left).toEqual(["Visa"]);
    expect(JSON.parse(text).accounts[0].items.map((i: { title: string }) => i.title)).toEqual(["Login"]);
  });

  it("refuses a CXF file of another major version", async () => {
    const j = JSON.parse(vec("cxf-sample.json"));
    j.version = { major: 2, minor: 0 };
    await expect(readImport(JSON.stringify(j))).rejects.toThrow(/version 2\.0/);
  });
});

describe("Bitwarden passkeys (#1670)", () => {
  it("a passkey with keyValue is imported and signs; one without stays behind with the reason", async () => {
    const r = await readImport(vec("bitwarden-passkey.json"));
    expect(r.source).toBe("bitwarden-json");
    const bw = r.items.find((i) => i.body.title === "BW site")!.body;
    const pk = bw.passkey as StoredPasskey;
    expect(pk).toMatchObject({ rpId: "bw.example.com", userName: "bw", userDisplayName: "BW User", credentialId: bitwardenCredentialId("4f6c2d1e-8a9b-4c3d-9e8f-0a1b2c3d4e5f") });
    expect(fromB64url(pk.credentialId)).toHaveLength(16);
    expect(pk.created_at).toBe(Date.parse("2026-01-02T03:04:05.000Z"));
    expect(await signsFor(pk, JSON.parse(vec("bitwarden-passkey.pub.json")))).toBe(true);
    const nk = r.items.find((i) => i.body.title === "No key")!.body;
    expect(nk.passkey).toBeUndefined();
    expect(nk.password).toBe("pw2");
    expect(r.partial).toEqual([{ where: "item 2 (No key)", reason: expect.stringMatching(/private key is not in this export/) }]);
  });

  it("credential ids: GUID → its 16 bytes, b64. prefix → the rest", () => {
    expect(bitwardenCredentialId("00010203-0405-0607-0809-0a0b0c0d0e0f")).toBe(toB64url(Uint8Array.from({ length: 16 }, (_, i) => i)));
    expect(bitwardenCredentialId("b64.AAEC")).toBe("AAEC");
  });
});
