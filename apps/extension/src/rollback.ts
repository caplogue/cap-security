// 監査 T-10 in the extension: the server served an older or incomplete copy
// of a vault (core throws RollbackDetected from sync). The background locks
// the vault at once (nothing from that copy is shown or filled, nothing is
// written) and the popup shows the warning until an unlock goes through.
import type { ManifestSeqStore } from "@cap/core";

export const ROLLBACK_TEXT =
  "The server returned an older state of the vault. Writing is stopped and the vault was locked: do not trust what it shows, and tell the server's operator.";

type LocalStorage = {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
};

/**
 * The highest manifest seq this browser verified, per vault, in the extension's
 * storage.local (kept across restarts). Keyed by server too: one extension can
 * be pointed at another instance later.
 */
export function manifestSeqsIn(storage: LocalStorage, server: string): ManifestSeqStore {
  const key = (vaultId: string) => `ms:${server}|${vaultId}`;
  return {
    get: async (vaultId) => {
      const v = (await storage.get([key(vaultId)]))[key(vaultId)];
      return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
    },
    set: (vaultId, seq) => storage.set({ [key(vaultId)]: seq }),
    remove: (vaultId) => storage.remove(key(vaultId)),
  };
}
