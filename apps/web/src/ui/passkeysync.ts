// #1672: in the Windows desktop app, tells Windows which passkeys the vault holds after each sync, so Windows'
// sign-in window lists them under CAP SECURITY (apps/desktop/src/preload.cjs passkeySync → plugin exe "sync").
// Only the ids and names leave the page: never a private key or a PRF secret.
import type { ItemBody, StoredPasskey } from "@cap/core";
import { items } from "./state.ts";

type Bridge = { passkeySync?: (list: unknown[]) => Promise<unknown> };
const bridge = (): Bridge | undefined => (globalThis as { capDesktop?: Bridge }).capDesktop;

export function syncOsPasskeys(): void {
  const send = bridge()?.passkeySync;
  if (!send) return;
  const list = [];
  for (const it of items.values()) {
    if (it.deleted || it.trashed) continue;
    const p = (it.body as ItemBody | null)?.passkey as StoredPasskey | undefined;
    if (!p || typeof p.credentialId !== "string" || typeof p.rpId !== "string") continue;
    list.push({
      credentialId: p.credentialId,
      rpId: p.rpId,
      rpName: String((it.body as ItemBody).title ?? p.rpId),
      userHandle: p.userHandle ?? "",
      userName: p.userName ?? "",
      userDisplayName: p.userDisplayName ?? "",
    });
  }
  void send(list).catch(() => {});
}
