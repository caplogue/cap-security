// WebAuthn glue for the web vault: JSON options from the server → browser
// API → JSON for the server. The PRF output is returned separately and is
// NEVER put into what goes to the server (clientExtensionResults is sent empty).
import { type Bytes, type PasskeyChallenge, fromB64url, toB64url } from "@cap/core";
import { appKey, askKey, UseWebAuthn } from "./appkey.ts";
import { withWindowsFree } from "./desktopkey.ts";
import { inApp } from "./inapp.ts";

/** #3506: a touch without the PIN works in a browser and, through the app, on Android (#3262); not in the iOS app. */
export const pinlessOffered = () => !appKey() || inApp() === "android";

/** In the Android app a security key works through the app (#1659), whatever the WebView offers. */
export const passkeysAvailable = () => !!appKey() || (typeof PublicKeyCredential !== "undefined" && !!navigator.credentials);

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

/**
 * How a credential is reached, always said: Chrome fills a missing list with "smart-card" too, which Google Play
 * services on Android cannot read, and the phone then never listens for the key (server: src/transports.ts).
 */
export function reach(v: unknown): AuthenticatorTransport[] {
  const known = Array.isArray(v) ? v.filter((t) => ["usb", "nfc", "ble", "hybrid", "internal"].includes(t)) : [];
  return (known.length ? known : ["hybrid", "internal", "nfc", "usb"]) as AuthenticatorTransport[];
}

function getOptions(ch: PasskeyChallenge, only?: string, pinless = false): CredentialRequestOptions {
  const o = ch.options as Json;
  const ids = only ? [only] : Object.keys(ch.prf_salts);
  const evalByCredential: Record<string, { first: Bytes }> = {};
  for (const id of ids) evalByCredential[id] = { first: buf(ch.prf_salts[id]!) };
  const said = new Map<string, unknown>((o.allowCredentials ?? []).map((c: Json) => [String(c.id), c.transports]));
  return {
    publicKey: {
      challenge: buf(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      // #3506: a touch without the PIN asks for no PRF (PRF on a security key always costs the PIN)
      userVerification: pinless ? "discouraged" : (o.userVerification ?? "required"),
      allowCredentials: ids.map((id) => ({ type: "public-key", id: buf(id), transports: reach(said.get(id)) })),
      ...(pinless ? {} : { extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs }),
    },
  };
}

/** The PRF output the Android app sent beside the credential (base64url), or null. */
function appPrf(v: unknown): Bytes | null {
  if (typeof v !== "string" || !v) return null;
  const u = buf(v);
  return u.length >= 32 ? u : null;
}

/** #1659: the Android app asks the YubiKey (CTAP2) for an assertion with the PRF salts, as the browser would. */
async function appGet(o: Json, ids: string[], salts: Record<string, string>): Promise<{ credential: Json; prf: Bytes | null }> {
  const only: Record<string, string> = {};
  for (const id of ids) if (salts[id]) only[id] = salts[id]!;
  const a = await askKey({
    op: "get",
    options: { challenge: o.challenge, rpId: o.rpId, timeout: o.timeout, userVerification: o.userVerification ?? "required", allowCredentials: ids.map((id) => ({ id })) },
    salts: only,
  });
  return { credential: a.credential as Json, prf: appPrf(a.prf) };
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
  if (appKey()) {
    // #1659: in the Android app the key is registered through the app; PRF is evaluated with one get() after it
    // #1663: the iOS app asks first whether it is a security key; for a passkey on the iPhone it says UseWebAuthn
    try {
      const made = await askKey({ op: "create", options: o });
      const credential = made.credential as Json;
      const id = String(credential.id);
      let prf: Bytes | null = null;
      if (made.enabled === true) {
        const again = await appGet({ challenge: toB64url(crypto.getRandomValues(new Uint8Array(32))), rpId: o.rp.id, userVerification: "required" }, [id], { [id]: ch.prf_salts[""]! });
        prf = again.prf;
      }
      return { credential, prf, id };
    } catch (e) {
      if (!(e instanceof UseWebAuthn)) throw e;
    }
  }
  const salt = buf(ch.prf_salts[""]!);
  const cred = (await withWindowsFree(() => navigator.credentials.create({
    publicKey: {
      rp: o.rp,
      user: { id: buf(o.user.id), name: o.user.name, displayName: o.user.displayName || o.user.name },
      challenge: buf(o.challenge),
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      attestation: "none",
      excludeCredentials: (o.excludeCredentials ?? []).map((c: Json) => ({ type: "public-key", id: buf(c.id), transports: reach(c.transports) })),
      authenticatorSelection: o.authenticatorSelection,
      // #1655: "security-key" when a YubiKey is being added (the browser offers USB/NFC first)
      ...(Array.isArray(o.hints) && o.hints.length ? { hints: o.hints } : {}),
      extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
    } as PublicKeyCredentialCreationOptions,
  }))) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  const ext = cred.getClientExtensionResults() as Json;
  let prf = prfFirst(cred);
  if (!prf && ext.prf?.enabled) {
    // Many authenticators only evaluate PRF during get(); ask once more. The
    // assertion itself is not used (the registration challenge is what counts).
    const again = (await withWindowsFree(() => navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: o.rp.id,
        userVerification: "required",
        allowCredentials: [{ type: "public-key", id: buf(cred.id), transports: reach((cred.response as AuthenticatorAttestationResponse).getTransports?.()) }],
        extensions: { prf: { evalByCredential: { [cred.id]: { first: salt } } } } as AuthenticationExtensionsClientInputs,
      },
    }))) as PublicKeyCredential | null;
    if (again) prf = prfFirst(again);
  }
  return { credential: toJSON(cred), prf, id: cred.id };
}

/**
 * navigator.credentials.get with PRF evaluated for every allowed credential. #3506: `pinless` touches without the
 * PIN and without PRF (this device holds a wrap). In the Android app the app talks to the key (#3262); the iOS app
 * does not do this yet: it throws.
 */
export async function getPasskey(ch: PasskeyChallenge, opts: { pinless?: boolean } = {}): Promise<{ credential: Json; prf: Bytes | null }> {
  if (opts.pinless) {
    if (!pinlessOffered()) throw new Error("A touch without the PIN is not offered in this app.");
    if (appKey()) {
      const o = ch.options as Json;
      const a = await appGet({ ...o, userVerification: "discouraged" }, Object.keys(ch.prf_salts), {});
      return { credential: a.credential, prf: null };
    }
    const cred = (await withWindowsFree(() => navigator.credentials.get(getOptions(ch, undefined, true)))) as PublicKeyCredential | null;
    if (!cred) throw new Error("No security key was used.");
    return { credential: toJSON(cred), prf: null };
  }
  if (appKey()) {
    try {
      return await appGet(ch.options as Json, Object.keys(ch.prf_salts), ch.prf_salts);
    } catch (e) {
      if (!(e instanceof UseWebAuthn)) throw e;
    }
  }
  const cred = (await withWindowsFree(() => navigator.credentials.get(getOptions(ch)))) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was used.");
  return { credential: toJSON(cred), prf: prfFirst(cred) };
}

// ---------- security keys (second step of a master-password sign-in; no PRF) ----------

/** navigator.credentials.create for a security key from the server's registration options. */
export async function createSecurityKey(options: Json): Promise<Json> {
  const o = options;
  if (appKey()) {
    // #4076: in the app the key is reached through the app, as for unlocking (the WebView's own WebAuthn is not there)
    try {
      return (await askKey({ op: "create", options: o })).credential as Json;
    } catch (e) {
      if (!(e instanceof UseWebAuthn)) throw e;
    }
  }
  const cred = (await withWindowsFree(() => navigator.credentials.create({
    publicKey: {
      rp: o.rp,
      user: { id: buf(o.user.id), name: o.user.name, displayName: o.user.displayName || o.user.name },
      challenge: buf(o.challenge),
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      attestation: "none",
      excludeCredentials: (o.excludeCredentials ?? []).map((c: Json) => ({ type: "public-key", id: buf(c.id), transports: reach(c.transports) })),
      authenticatorSelection: o.authenticatorSelection,
    },
  }))) as PublicKeyCredential | null;
  if (!cred) throw new Error("No security key was added.");
  return toJSON(cred);
}

const ROAMING = ["usb", "nfc", "ble"];
let widen = false;

/**
 * #4514: what the browser is asked for the second step. When every key is reached over USB, NFC or Bluetooth the
 * request also carries the hint "security-key", so that a browser that reads hints goes to the key first.
 * `wider` (from the server) names the keys whose transports were never recorded: they are asked as "nfc, usb",
 * and with every transport once a try was cancelled or timed out (a key that is in fact a phone or this device).
 */
export function keyRequest(o: Json, wide = false): PublicKeyCredentialRequestOptions {
  const wider: string[] = wide && Array.isArray(o.wider) ? o.wider.map(String) : [];
  const allowCredentials = (o.allowCredentials ?? []).map((c: Json) => ({
    type: "public-key" as const,
    id: buf(c.id),
    transports: reach(wider.includes(String(c.id)) ? undefined : c.transports),
  }));
  const keysOnly = allowCredentials.length > 0 && allowCredentials.every((c: { transports: string[] }) => c.transports.every((t) => ROAMING.includes(t)));
  return {
    challenge: buf(o.challenge),
    rpId: o.rpId,
    timeout: o.timeout,
    userVerification: o.userVerification ?? "discouraged",
    allowCredentials,
    ...(keysOnly ? { hints: ["security-key"] } : {}),
  } as PublicKeyCredentialRequestOptions;
}

/** navigator.credentials.get for the second step: touch one of the account's keys. */
export async function touchSecurityKey(options: Json): Promise<Json> {
  const o = options;
  if (appKey()) {
    // #4076: the second step of a master-password sign-in in the Android app (0.39.3 on Android 17) went to the
    // WebView's navigator.credentials and failed there ("error connecting web authentication service"). The key is
    // reached through the app as for unlocking; no PRF salts (the second step needs none)
    try {
      const ids = (o.allowCredentials ?? []).map((c: Json) => String(c.id));
      return (await appGet({ ...o, userVerification: o.userVerification ?? "discouraged" }, ids, {})).credential;
    } catch (e) {
      if (!(e instanceof UseWebAuthn)) throw e;
    }
  }
  let cred: PublicKeyCredential | null;
  try {
    cred = (await withWindowsFree(() => navigator.credentials.get({ publicKey: keyRequest(o, widen) }))) as PublicKeyCredential | null;
  } catch (e) {
    // the next try also looks where a key of unknown reach may be (this device, another phone)
    if (e instanceof DOMException && e.name === "NotAllowedError" && Array.isArray(o.wider) && o.wider.length) widen = true;
    throw e;
  }
  widen = false;
  if (!cred) throw new Error("No security key was used.");
  return toJSON(cred);
}
