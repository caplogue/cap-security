// allowCredentials[].transports of every WebAuthn request.
//
// They are never left out: Chrome fills a missing list with every transport it knows, "smart-card" among them, and
// Google Play services on Android cannot read that one. The phone then said "no passkeys available" and never
// listened for the YubiKey (Pixel 10, Android 17, Chrome 159, 2026-12-26). For the same reason "smart-card" is
// kept in the database as reported but never sent back.
const KNOWN = ["usb", "nfc", "ble", "hybrid", "internal", "smart-card"] as const;
export type Transport = "usb" | "nfc" | "ble" | "hybrid" | "internal";
const ANY: Transport[] = ["hybrid", "internal", "nfc", "usb"];
const KEY: Transport[] = ["nfc", "usb"];
const DEVICE: Transport[] = ["hybrid", "internal"];

/** The reported transports, keeping only known names (the browser's list is not trusted as is). */
export function reportedTransports(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return [...new Set(v.filter((t): t is string => typeof t === "string" && (KNOWN as readonly string[]).includes(t)))].sort();
}

/** What a request says for a credential, from the stored JSON; everything when it is not known. */
export function askTransports(stored: string | null | undefined): Transport[] {
  let list: string[] = [];
  try {
    list = stored ? reportedTransports(JSON.parse(stored)) : [];
  } catch {
    list = [];
  }
  const usable = list.filter((t): t is Transport => t !== "smart-card");
  return usable.length ? usable : ANY;
}

/**
 * #4514: the same for a key registered for the second step, which means a key in the hand. When the way it is
 * reached was never recorded, the request says "nfc, usb": with "internal" and "hybrid" in the list an Android
 * phone looks for a passkey of its own first and the key is reached only through "another way". `known` is false
 * for such a key, so that the page can ask again with every transport when the first try did not reach it.
 */
export function keyTransports(stored: string | null | undefined): { transports: Transport[]; known: boolean } {
  const asked = askTransports(stored);
  const known = asked !== ANY;
  return { transports: known ? asked : KEY, known };
}

/** For the made-up credential of an unknown email: as a real key or a real device would have it. */
export const fakeTransports = (byte: number): Transport[] => (byte & 1 ? KEY : DEVICE);
