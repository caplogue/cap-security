// #3396: opening the vault with its passkey from the extension's own page.
//
// Chrome 122 and later lets an extension page ask for a passkey of a site it holds the host permission of
// (navigator.credentials.get with that site's rpId). The browser then names the extension's origin in what the
// passkey signs, and the server accepts that origin only for the project's own extension id (apps/server
// OWN_EXTENSION_ORIGINS). Firefox gives each install its own random origin, which no server can list, and Safari
// has no such call: there the button is not shown and the master password stays the way in.
export const PASSKEY_UNLOCK_MIN_CHROME = 122;

/** extensionUrl: ext.runtime.getURL(""); userAgent: navigator.userAgent. */
export function passkeyUnlockSupported(extensionUrl: string, userAgent: string): boolean {
  if (!extensionUrl.startsWith("chrome-extension://")) return false;
  const m = /(?:Chrome|Chromium)\/(\d+)\./.exec(userAgent);
  return !!m && Number(m[1]) >= PASSKEY_UNLOCK_MIN_CHROME;
}

/** What the server is sent of an assertion: these fields and nothing else (no extension results: the PRF output stays here). */
export interface PasskeyAssertion {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string };
  clientExtensionResults: Record<string, never>;
}

const B64URL = /^[A-Za-z0-9_-]+$/;
const b64 = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0 && v.length <= max && B64URL.test(v);

/** The assertion from a message, rebuilt field by field (anything else in it, PRF results included, is dropped). null: not one. */
export function assertionOf(v: unknown): PasskeyAssertion | null {
  if (!v || typeof v !== "object") return null;
  const c = v as Record<string, unknown>;
  const r = c.response as Record<string, unknown> | null;
  if (!r || typeof r !== "object" || c.type !== "public-key") return null;
  if (!b64(c.id, 1400) || !b64(c.rawId, 1400) || !b64(r.clientDataJSON, 4096) || !b64(r.authenticatorData, 2048) || !b64(r.signature, 2048)) return null;
  if (r.userHandle !== undefined && !b64(r.userHandle, 256)) return null;
  return {
    id: c.id,
    rawId: c.rawId,
    type: "public-key",
    response: { clientDataJSON: r.clientDataJSON, authenticatorData: r.authenticatorData, signature: r.signature, ...(r.userHandle !== undefined ? { userHandle: r.userHandle } : {}) },
    clientExtensionResults: {},
  };
}

/** The PRF output on its way from the window to the background (32 bytes, base64url): never part of a request to the server. */
export const isPrf = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);
