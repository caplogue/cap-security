// After the extension signs in with a stored passkey: write when it was last used (body.passkey.last_used_at),
// so the vault screens can show it. A failure (offline, a read-only shared vault, a newer revision) is
// swallowed: the signature has already gone back to the page.
import { type ItemBody, type VaultItem, passkeyUsed } from "@cap/core";

interface Writer {
  putItem(id: string, revision: number, body: ItemBody, vaultId?: string): Promise<number>;
}

/** The item as saved with the new last use, or null when nothing was written. */
export async function recordPasskeyUse(c: Writer, it: VaultItem, now = Date.now()): Promise<VaultItem | null> {
  const body = it.body ? passkeyUsed(it.body as ItemBody, now) : null;
  if (!body) return null;
  try {
    const revision = await c.putItem(it.id, it.revision, body, it.vault_id);
    return { ...it, revision, updated_at: now, body };
  } catch {
    return null;
  }
}
