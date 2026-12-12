// Which vaults a site's passkey may go to or be used from (#1669). The personal vault and any
// shared vault this account may write to (owner / write) can hold a new passkey; a read-only
// shared vault and another account's vault opened through emergency access cannot. Passkeys
// in every open vault, read-only ones included, can sign in; marks (Signal API, last used)
// are written only where this account may write.
import type { VaultInfo } from "@cap/core";

export const canWrite = (v: VaultInfo | undefined): boolean => !!v && v.kind !== "emergency" && v.role !== "read";

/** The vaults a new passkey may be saved to: personal first, then the writable shared vaults. */
export function writableVaults(vaults: readonly VaultInfo[]): VaultInfo[] {
  const ok = vaults.filter(canWrite);
  return [...ok.filter((v) => v.kind === "personal"), ...ok.filter((v) => v.kind !== "personal")];
}

/** Same names as the vault's own screens (apps/web/src/ui/vaults.ts vaultLabel). */
export function vaultLabel(v: VaultInfo | undefined, id = v?.id ?? ""): string {
  if (v?.kind === "personal") return "Personal vault";
  if (v?.kind === "emergency") return `Emergency access ${id.slice(0, 6)}`;
  return `Shared vault ${id.slice(0, 6)}`;
}

/** The vault a create goes to: the one asked for when it is writable, else the default (personal, or the first writable). null = none. */
export function saveTarget(vaults: readonly VaultInfo[], asked?: string): string | null {
  const ok = writableVaults(vaults);
  if (asked !== undefined) return ok.some((v) => v.id === asked) ? asked : null;
  return ok[0]?.id ?? null;
}
