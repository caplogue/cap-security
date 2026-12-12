// #1668: apply a site's WebAuthn Signal API call to the open vault's passkeys of that rpId (the caller has
// checked the rpId against the tab's origin). Marks or renames only, never deletes; each changed item is
// saved on the server, a failed save (read-only shared vault, a newer revision) is skipped.
import { type ItemBody, type PasskeySignal, type VaultItem, applyPasskeySignal, itemKey } from "@cap/core";

interface Writer {
  putItem(id: string, revision: number, body: ItemBody, vaultId?: string): Promise<number>;
}

/** Returns how many items were changed. `since` / `now()` are the vault's epoch: a lock in between stops the in-memory update. */
export async function applySignal(
  c: Writer, items: Map<string, VaultItem>, signal: PasskeySignal, since: number, epochNow: () => number, now = Date.now(),
  writable: (vaultId: string) => boolean = () => true,
): Promise<number> {
  let n = 0;
  for (const it of [...items.values()]) {
    if (!it.body || it.deleted || !writable(it.vault_id)) continue; // #1669: a read-only vault is not written
    const body = applyPasskeySignal(it.body as ItemBody, signal, now);
    if (!body) continue;
    try {
      const revision = await c.putItem(it.id, it.revision, body, it.vault_id);
      if (epochNow() === since && items.get(itemKey(it))?.revision === it.revision) items.set(itemKey(it), { ...it, revision, updated_at: now, body });
      n++;
    } catch {
      /* not writable here: skip */
    }
  }
  return n;
}
