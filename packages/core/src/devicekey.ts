// Device key (v0.22): an optional second secret that never reaches the server.
//
// When an account turns it on, the key derived from the master password (MK)
// is combined with 128 random bits kept only on the user's devices:
//
//   MK' = HKDF-SHA-256(MK ∥ DK, "cap/v1/device-key")
//
// and MK' takes MK's place for AK and KEK. Someone who copies the server's
// database then cannot test password guesses at all: without DK every guess
// gives a wrong AK. A new device needs DK once (from the emergency kit); the
// recovery code still works without it and turns it off.
//
// The server only learns that the account uses a device key (prelogin answers
// it, with fake answers for unknown emails, see the server's prelogin.ts).
import { b32decode, b32encode } from "./base32.ts";
import { hkdf } from "./crypto.ts";
import { type Bytes, concat, randomBytes } from "./encoding.ts";

export const DEVICE_KEY_LABEL = "cap/v1/device-key";
const DK_BYTES = 16;
const PREFIX = "CAPK";

/** A new device key in its written form: CAPK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X (128 bits). */
export function newDeviceKey(): string {
  return formatDeviceKey(randomBytes(DK_BYTES));
}

export function formatDeviceKey(bytes: Uint8Array): string {
  if (bytes.length !== DK_BYTES) throw new Error("device key must be 16 bytes");
  return [PREFIX, ...b32encode(bytes).match(/.{1,5}/g)!].join("-");
}

/** Reads a device key as typed: case, spaces, dashes and the CAPK prefix are optional. */
export function parseDeviceKey(text: string): Bytes {
  let s = text.toUpperCase().replace(/[\s-]/g, "");
  if (s.startsWith(PREFIX)) s = s.slice(PREFIX.length);
  const bytes = s.length === 26 ? b32decode(s) : null;
  if (!bytes || bytes.length !== DK_BYTES) throw new Error("this is not a device key (it starts with CAPK- and has 26 letters and digits after it)");
  return new Uint8Array(bytes);
}

export const isDeviceKey = (text: string): boolean => {
  try {
    parseDeviceKey(text);
    return true;
  } catch {
    return false;
  }
};

/** MK → MK' when the account uses a device key. MK itself is left untouched. */
export async function applyDeviceKey(mk: Uint8Array, deviceKey: string): Promise<Bytes> {
  const dk = parseDeviceKey(deviceKey);
  const ikm = concat(mk, dk);
  try {
    return await hkdf(ikm, DEVICE_KEY_LABEL);
  } finally {
    ikm.fill(0);
    dk.fill(0);
  }
}

/** Where an app keeps device keys: per account email, on this device only. */
export interface DeviceKeyStore {
  get(email: string): Promise<string | null> | string | null;
  set(email: string, key: string): Promise<void> | void;
  remove(email: string): Promise<void> | void;
}

/** Thrown when the account uses a device key and this device does not have it. */
export class DeviceKeyRequired extends Error {
  constructor() {
    super("this account uses a device key: enter it from your emergency kit");
    this.name = "DeviceKeyRequired";
  }
}

/** A store in memory (tests, one-off CLI runs). */
export function memoryDeviceKeys(init: Record<string, string> = {}): DeviceKeyStore {
  const m = new Map(Object.entries(init));
  return {
    get: (e) => m.get(e.toLowerCase()) ?? null,
    set: (e, k) => void m.set(e.toLowerCase(), k),
    remove: (e) => void m.delete(e.toLowerCase()),
  };
}
