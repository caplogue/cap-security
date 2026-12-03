// WebAuthn glue for the web vault: JSON options from the server → browser
// API → JSON for the server. The PRF output is returned separately and is
// NEVER put into what goes to the server (clientExtensionResults is sent empty).
import { type Bytes, type PasskeyChallenge, fromB64url, toB64url } from "@cap/core";

export const passkeysAvailable = () => typeof PublicKeyCredential !== "undefined" && !!navigator.credentials;

const buf = (s: string) => fromB64url(s) as Bytes;
const b64 = (b: ArrayBuffer | ArrayBufferView | null | undefined) =>
  b ? toB64url(b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength)) : undefined;

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function prfFirst(cred: PublicKeyCredential): Bytes | null {
  const r = (cred.getClientExtensionResults() as Json).prf?.results?.first as ArrayBuffer | ArrayBufferView | undefined;
  if (!r) return null;
  const u = r instanceof ArrayBuffer ? new Uint8Array(r) : new Uint8Array(r.buffer, r.byteOffset, r.byteLength);
  return u.length >= 32 ? (Uint8Array.from(u) as Bytes) : null;
}

/** Only what the server needs to verify. PRF results are deliberately left out. */
function toJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: b64(r.clientDataJSON) };
  if ("attestationObject" in r && r.attestationObject) {
    response.attestationObject = b64(r.attestationObject);
    response.transports = typeof r.getTransports === "function" ? r.getTransports() : [];
  } else {
    response.authenticatorData = b64(r.authenticatorData);
    response.signature = b64(r.signature);
    if (r.userHandle) response.userHandle = b64(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: b64(cred.rawId),
    type: cred.type,
    response,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: {},
  };
}

function getOptions(ch: PasskeyChallenge, only?: string): CredentialRequestOptions {
  const o = ch.options as Json;
  const ids = only ? [only] : Object.keys(ch.prf_salts);
  const evalByCredential: Record<string, { first: Bytes }> = {};
  for (const id of ids) evalByCredential[id] = { first: buf(ch.prf_salts[id]!) };
  return {
    publicKey: {
      challenge: buf(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      userVerification: o.userVerification ?? "required",
      allowCredentials: ids.map((id) => ({ type: "public-key", id: buf(id) })),
      extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
    },
  };
}

export interface CreatedPasskey {
  credential: Json;
  /** null when the authenticator does not support PRF: it cannot unlock the vault. */
  prf: Bytes | null;
  id: string;
}

/** navigator.credentials.create with PRF. Falls back to one get() if create gave no PRF output. */
export async function createPasskey(ch: PasskeyChallenge): Promise<CreatedPasskey> {
  const o = ch.options as Json;
  const salt = buf(ch.prf_salts[""]!);
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: o.rp,
      user: { id: buf(o.user.id), name: o.user.name, displayName: o.user.displayName || o.user.name },
      challenge: buf(o.challenge),
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      attestation: "none",
      excludeCredentials: (o.excludeCredentials ?? []).map((c: Json) => ({ type: "public-key", id: buf(c.id) })),
      authenticatorSelection: o.authenticatorSelection,
      extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  const ext = cred.getClientExtensionResults() as Json;
  let prf = prfFirst(cred);
  if (!prf && ext.prf?.enabled) {
    // Many authenticators only evaluate PRF during get(); ask once more. The
    // assertion itself is not used (the registration challenge is what counts).
    const again = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: o.rp.id,
        userVerification: "required",
        allowCredentials: [{ type: "public-key", id: buf(cred.id) }],
        extensions: { prf: { evalByCredential: { [cred.id]: { first: salt } } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (again) prf = prfFirst(again);
  }
  return { credential: toJSON(cred), prf, id: cred.id };
}

/** navigator.credentials.get with PRF evaluated for every allowed credential. */
export async function getPasskey(ch: PasskeyChallenge): Promise<{ credential: Json; prf: Bytes | null }> {
  const cred = (await navigator.credentials.get(getOptions(ch))) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was used.");
  return { credential: toJSON(cred), prf: prfFirst(cred) };
}

// ---------- security keys (second step of a master-password sign-in; no PRF) ----------

/** navigator.credentials.create for a security key from the server's registration options. */
export async function createSecurityKey(options: Json): Promise<Json> {
  const o = options;
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: o.rp,
      user: { id: buf(o.user.id), name: o.user.name, displayName: o.user.displayName || o.user.name },
      challenge: buf(o.challenge),
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      attestation: "none",
      excludeCredentials: (o.excludeCredentials ?? []).map((c: Json) => ({ type: "public-key", id: buf(c.id) })),
      authenticatorSelection: o.authenticatorSelection,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No security key was added.");
  return toJSON(cred);
}

/** navigator.credentials.get for the second step: touch one of the account's keys. */
export async function touchSecurityKey(options: Json): Promise<Json> {
  const o = options;
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: buf(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      userVerification: o.userVerification ?? "discouraged",
      allowCredentials: (o.allowCredentials ?? []).map((c: Json) => ({ type: "public-key", id: buf(c.id), transports: c.transports })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No security key was used.");
  return toJSON(cred);
}
