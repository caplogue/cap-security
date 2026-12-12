// ---------- #1658 desktop app: pulling the security key out locks the vault ----------
//
// Only in the desktop app (apps/desktop): its preload (src/preload.cjs) puts `capDesktop` on the page;
// a browser has no way to know a USB key was pulled out, so the switch is not shown there.
// The page tells the app when the vault was opened with a removable security key (the passkey
// answered as "cross-platform": a YubiKey over USB). The app then watches the USB devices and, once
// no Yubico device (vendor 0x1050) is left, locks the window the way it does for a screen lock
// (a reload: the keys are gone from memory). Opening with the master password or with this
// computer's own passkey (Windows Hello) never arms it.

//
// #1659 Android app: the app itself knows how the key was reached (appkey.ts, YubiKeyBridge.java). Over USB-C,
// pulling the key out locks the vault; over NFC there is nothing to pull, so the vault locks a set time after
// it was opened (5, 15 or 60 minutes, 15 by default) and holding the key to the phone again opens it.

import { appKey, tellKey } from "../appkey.ts";

type Bridge = { keyUnlocked(on: boolean): void; keyWatch?: boolean };
const bridge = (): Bridge | undefined => (globalThis as { capDesktop?: Bridge }).capDesktop;

const LS = "cap.keyPullLock";
const LS_NFC = "cap.keyNfcMinutes";
export const NFC_MINUTES = [5, 15, 60] as const;

/** whether this page runs in the desktop app that can watch the USB key, or in the Android app (#1659) */
export const keyPullAvailable = (): boolean => !!bridge()?.keyWatch || !!appKey();

/** the Android app only: the time limit after opening with a key held to the phone (NFC) */
export const nfcLimitAvailable = (): boolean => !!appKey();

export function nfcMinutes(): number {
  try {
    const m = Number(localStorage.getItem(LS_NFC));
    return (NFC_MINUTES as readonly number[]).includes(m) ? m : 15;
  } catch {
    return 15;
  }
}

export function setNfcMinutes(m: number) {
  if (!(NFC_MINUTES as readonly number[]).includes(m)) return;
  try {
    localStorage.setItem(LS_NFC, String(m));
  } catch {}
}

/** the owner's choice, on by default */
export function keyPullOn(): boolean {
  try {
    return localStorage.getItem(LS) !== "0";
  } catch {
    return true;
  }
}

export function setKeyPull(on: boolean) {
  try {
    localStorage.setItem(LS, on ? "1" : "0");
  } catch {}
  if (!on) keyPullOff();
}

/** after an unlock: arms the watch only for a removable key and only when the switch is on */
export function unlockedWith(attachment: unknown) {
  const on = attachment === "cross-platform" && keyPullOn();
  bridge()?.keyUnlocked(on);
  if (appKey()) tellKey({ op: "unlocked", on, minutes: nfcMinutes() });
}

/** every lock and sign-out, and every unlock that is not with a key */
export const keyPullOff = () => {
  bridge()?.keyUnlocked(false);
  if (appKey()) tellKey({ op: "unlocked", on: false });
};
