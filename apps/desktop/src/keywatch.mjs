// #1658: pulling the security key out locks the vault.
//
// The page says (preload.cjs → main.mjs) when the vault was opened with a removable security key.
// Which key answered cannot be matched to a USB device, so the rule is: once no Yubico device
// (USB vendor 0x1050) is plugged in any more, lock. Arming with no Yubico device present means the
// key was not a USB YubiKey (NFC, a phone): then nothing is watched, or the vault would close at once.
// Opening with the master password or this computer's own passkey never arms it.

export const YUBICO = 0x1050;

/** whether a Yubico device is among the listed USB devices ({ vendorId } as node-usb v3 gives them) */
export const hasKey = (devices) => Array.isArray(devices) && devices.some((d) => Number(d?.vendorId) === YUBICO);

/**
 * list(): the USB devices now (a promise); lock(): what to do when the key is gone.
 * arm(true) after a key unlock, arm(false) on every lock; changed() after every attach/detach (and on the poll).
 */
export function keyWatch({ list, lock }) {
  let armed = false;
  let gen = 0;
  return {
    get armed() {
      return armed;
    },
    async arm(on) {
      const g = ++gen;
      if (!on) {
        armed = false;
        return false;
      }
      const present = hasKey(await list().catch(() => []));
      if (g === gen) armed = present;
      return armed;
    },
    async changed() {
      if (!armed) return false;
      const g = gen;
      let devices;
      try {
        devices = await list();
      } catch {
        // a list that could not be read is not "the key is gone"
        return false;
      }
      if (g !== gen || !armed || hasKey(devices)) return false;
      armed = false;
      gen++;
      lock();
      return true;
    },
  };
}
