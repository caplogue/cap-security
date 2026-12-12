// #1667: WebAuthn extensions answered by the vault's passkeys: credProps, PRF, largeBlob.
import { createHash, createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { LARGE_BLOB_MAX, createPasskey, getAssertion, getAssertionWith, prfEval } from "../src/passkey.ts";
import { fromB64url, toB64url } from "../src/encoding.ts";

const ch = toB64url(new Uint8Array(32).fill(7));
const base = { origin: "https://example.com", rpId: "example.com", challenge: ch, userHandle: "dXNlcg", userName: "me", userDisplayName: "Me", algs: [-7] };
const at = { origin: "https://example.com", rpId: "example.com", challenge: ch };
const salt = (n: number) => toB64url(new Uint8Array(32).fill(n));

describe("WebAuthn extensions (#1667)", () => {
  it("credProps says the credential is discoverable (rk: true); nothing asked, nothing answered", async () => {
    expect((await createPasskey(base, { credProps: true })).response.clientExtensionResults).toEqual({ credProps: { rk: true } });
    expect((await createPasskey(base)).response.clientExtensionResults).toEqual({});
  });

  it("PRF is HMAC-SHA256(secret, SHA-256('WebAuthn PRF' || 0x00 || salt))", async () => {
    const secret = toB64url(new Uint8Array(32).fill(1));
    const s = salt(9);
    const h = createHash("sha256").update(Buffer.concat([Buffer.from("WebAuthn PRF"), Buffer.of(0), Buffer.from(fromB64url(s))])).digest();
    const want = createHmac("sha256", Buffer.from(fromB64url(secret))).update(h).digest();
    expect(Buffer.from(fromB64url(await prfEval(secret, s))).equals(want)).toBe(true);
  });

  it("PRF: the same salt gives the same value every time, another salt another value; first and second", async () => {
    const made = await createPasskey(base, { prf: { eval: { first: salt(1) } } });
    expect(made.response.clientExtensionResults.prf?.enabled).toBe(true);
    expect(made.stored.prfSecret && fromB64url(made.stored.prfSecret).length).toBe(32);
    const atCreate = made.response.clientExtensionResults.prf?.results?.first;
    const a = await getAssertionWith(made.stored, at, { prf: { eval: { first: salt(1), second: salt(2) } } });
    const b = await getAssertionWith(made.stored, at, { prf: { eval: { first: salt(1), second: salt(2) } } });
    const r = a.assertion.clientExtensionResults.prf!.results!;
    expect(r.first).toBe(atCreate);
    expect(r.first).toBe(b.assertion.clientExtensionResults.prf!.results!.first);
    expect(r.second).toBe(b.assertion.clientExtensionResults.prf!.results!.second);
    expect(r.second).not.toBe(r.first);
    expect(fromB64url(r.first).length).toBe(32);
    expect(a.changed).toBe(false);
    // another passkey: another secret, another value for the same salt
    const other = await createPasskey(base);
    const o = await getAssertionWith(other.stored, at, { prf: { eval: { first: salt(1) } } });
    expect(o.assertion.clientExtensionResults.prf!.results!.first).not.toBe(r.first);
  });

  it("PRF: evalByCredential picks this credential's salts, eval otherwise", async () => {
    const { stored } = await createPasskey(base);
    const byCred = await getAssertionWith(stored, at, { prf: { eval: { first: salt(1) }, evalByCredential: { [stored.credentialId]: { first: salt(5) } } } });
    expect(byCred.assertion.clientExtensionResults.prf!.results!.first).toBe(await prfEval(stored.prfSecret!, salt(5)));
    const other = await getAssertionWith(stored, at, { prf: { eval: { first: salt(1) }, evalByCredential: { someoneElse: { first: salt(5) } } } });
    expect(other.assertion.clientExtensionResults.prf!.results!.first).toBe(await prfEval(stored.prfSecret!, salt(1)));
  });

  it("PRF on an older passkey makes its secret once (the caller saves it), then stays the same", async () => {
    const { stored } = await createPasskey(base);
    const { prfSecret: _none, ...old } = stored;
    const first = await getAssertionWith(old, at, { prf: { eval: { first: salt(3) } } });
    expect(first.changed).toBe(true);
    expect(first.passkey.prfSecret).toBeTruthy();
    const again = await getAssertionWith(first.passkey, at, { prf: { eval: { first: salt(3) } } });
    expect(again.changed).toBe(false);
    expect(again.assertion.clientExtensionResults.prf!.results!.first).toBe(first.assertion.clientExtensionResults.prf!.results!.first);
    // a sign-in without PRF does not touch it
    expect((await getAssertionWith(old, at)).changed).toBe(false);
  });

  it("largeBlob: supported at registration, write then read back, too large is not written, read+write refused", async () => {
    const made = await createPasskey(base, { largeBlob: { support: "preferred" } });
    expect(made.response.clientExtensionResults.largeBlob).toEqual({ supported: true });
    const empty = await getAssertionWith(made.stored, at, { largeBlob: { read: true } });
    expect(empty.assertion.clientExtensionResults.largeBlob).toEqual({});
    const blob = toB64url(new TextEncoder().encode("a certificate or a note"));
    const w = await getAssertionWith(made.stored, at, { largeBlob: { write: blob } });
    expect(w.assertion.clientExtensionResults.largeBlob).toEqual({ written: true });
    expect(w.changed).toBe(true);
    const r = await getAssertionWith(w.passkey, at, { largeBlob: { read: true } });
    expect(r.assertion.clientExtensionResults.largeBlob).toEqual({ blob });
    const big = await getAssertionWith(w.passkey, at, { largeBlob: { write: toB64url(new Uint8Array(LARGE_BLOB_MAX + 1)) } });
    expect(big.assertion.clientExtensionResults.largeBlob).toEqual({ written: false });
    expect(big.changed).toBe(false);
    await expect(getAssertionWith(w.passkey, at, { largeBlob: { read: true, write: blob } })).rejects.toThrow(/read and write/);
  });

  it("getAssertion without extensions answers none and still refuses a foreign rpId", async () => {
    const { stored } = await createPasskey(base);
    expect((await getAssertion(stored, at)).clientExtensionResults).toEqual({});
    await expect(getAssertionWith(stored, { ...at, rpId: "evil.example" }, { prf: { eval: { first: salt(1) } } })).rejects.toThrow(/another site/);
  });
});
