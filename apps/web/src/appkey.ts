// #1659: a YubiKey (NFC or USB-C) opens the vault inside the Android app.
// #1663: and inside the iOS app (NFC, Lightning, USB-C): apps/ios YubiKeyBridge.swift gives the same window.CAPYubiKey.
//
// Inside the app's WebView a security key's PRF output cannot be had reliably, so the page asks the app,
// which talks to the key itself with Yubico's library (apps/android YubiKeyBridge.java). The bridge is an
// androidx.webkit WebMessageListener that exists only in the vault's origin and answers only the top frame:
//   window.CAPYubiKey.postMessage(json {id, op: "get" | "create", options, salts?})
//   answered by a "message" event on window.CAPYubiKey: a JSON string {id, ok, credential?, prf?, enabled?, error?}
//   window.CAPYubiKey.postMessage(json {op: "unlocked", on, minutes}) (keypull.ts; no answer)
// The app builds the clientDataJSON for the vault's own origin and turns each PRF salt into the hmac-secret
// salt the way a browser does, so a key registered in a browser on a computer opens the vault here as it is.
// The PRF output comes back beside the credential and is never put into what goes to the server.

import { inApp } from "./inapp.ts";

type Bridge = { postMessage(json: string): void; addEventListener(t: "message", f: (e: { data: unknown }) => void): void };
export interface KeyAnswer {
  id?: unknown;
  ok?: boolean;
  credential?: Record<string, unknown>;
  prf?: unknown;
  enabled?: unknown;
  error?: unknown;
  /** #1663 (iOS): the owner chose "a passkey on this iPhone" instead of a security key: use WebAuthn as a browser does */
  fallback?: unknown;
}

/** The app was told to leave this one to the web view's own WebAuthn (iOS: iCloud Keychain passkeys work there). */
export class UseWebAuthn extends Error {}

let heard: Bridge | null = null;
const waiting = new Map<string, (a: KeyAnswer) => void>();

/** The Android or iOS app's key bridge, or null (a browser, an older app). */
export function appKey(): Bridge | null {
  const b = (window as unknown as { CAPYubiKey?: Bridge }).CAPYubiKey;
  const app = inApp();
  return (app === "android" || app === "ios") && b && typeof b.postMessage === "function" ? b : null;
}

function listen(b: Bridge) {
  if (heard === b) return;
  heard = b;
  b.addEventListener("message", (e) => {
    let a: KeyAnswer;
    try {
      a = JSON.parse(String(e.data)) as KeyAnswer;
    } catch {
      return;
    }
    const done = typeof a.id === "string" ? waiting.get(a.id) : undefined;
    if (!done) return;
    waiting.delete(a.id as string);
    done(a);
  });
}

/** One request to the key (the app shows its PIN screen); rejects with the app's message. */
export function askKey(m: Record<string, unknown>): Promise<KeyAnswer> {
  const b = appKey();
  if (!b) return Promise.reject(new Error("This app cannot use a security key."));
  listen(b);
  return new Promise<KeyAnswer>((resolve) => {
    const id = crypto.randomUUID();
    waiting.set(id, resolve);
    b.postMessage(JSON.stringify({ ...m, id }));
  }).then((a) => {
    if (a.fallback === true) throw new UseWebAuthn("the platform passkey was chosen");
    if (a.ok !== true || !a.credential || typeof a.credential !== "object") {
      throw new Error(typeof a.error === "string" && a.error ? a.error : "No security key was used.");
    }
    return a;
  });
}

/** A message that needs no answer (the key-pull lock). */
export function tellKey(m: Record<string, unknown>) {
  appKey()?.postMessage(JSON.stringify(m));
}
