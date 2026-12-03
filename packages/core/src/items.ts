// Client-side item lists are keyed by (vault id, item id), never by item id
// alone: item ids are chosen by whoever writes the item, so a co-member of a
// shared vault could reuse the id of one of your items and, in a list keyed by
// id, replace it with an item of theirs (THREAT_MODEL.md, "Sharing").
import type { VaultItem } from "./client.ts";

/** The list key of an item: "<vault id>/<item id>". Both ids are base64url, so "/" cannot occur in either. */
export const itemKey = (it: { vault_id: string; id: string }): string => `${it.vault_id}/${it.id}`;

/**
 * Applies synced rows to a list keyed by itemKey: tombstones (and rows without
 * a body) remove, the rest replace. `skip` leaves out rows of some vaults.
 */
export function applySync<T>(list: Map<string, VaultItem<T>>, rows: Iterable<VaultItem<T>>, skip?: (vaultId: string) => boolean): void {
  for (const it of rows) {
    if (skip?.(it.vault_id)) continue;
    if (it.deleted || !it.body) list.delete(itemKey(it));
    else list.set(itemKey(it), it);
  }
}
