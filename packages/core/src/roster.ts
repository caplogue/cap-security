// Audit T-60 (docs/PQ_SHARING.md §3): the roster of a shared vault.
//
// Each shared vault keeps one reserved item, ROSTER_ID, encrypted under the vault
// key like every other item (so only members read or write it, and the vault
// manifest stops the server from rolling it back). It records, per member, the
// public key that an owner checked when the member was added (contact code and
// fingerprint read aloud) or confirmed later. A device compares the key the
// server lists now with that pin: same = checked, different = the key changed
// since it was checked, no pin = not checked. The item is never shown in item
// lists, exports or the offline copy's list.

import { ID_RE } from "./encoding.ts";

/** The reserved item id of a shared vault's roster (fits ID_RE, never made by newId(): 16 chars with dashes). */
export const ROSTER_ID = "cap-vault-roster";

/** How a pin was made: by contact code with the fingerprint read aloud, by contact code alone, a key upgrade, or a service account made on the owner's device. */
export type PinHow = "code+voice" | "code" | "upgrade" | "service";

export interface RosterPin {
  /** base64url X25519 public key that was checked */
  pk1: string | null;
  /** base64url X-Wing public key (PQ_SHARING.md §2), once upgraded */
  pk2: string | null;
  /** account id of the member who checked it */
  checked_by: string | null;
  /** seconds since the epoch */
  checked_at: number;
  how: PinHow;
}

export interface VaultRoster {
  v: 1;
  kind: "roster";
  members: Record<string, RosterPin>;
  /**
   * #1762 (PQ_SHARING.md §3.5 phase 2): members whose seal of the current vault key is v2 (X-Wing),
   * written by the owner device right after the rotation that sealed them. A member with a pinned
   * pk2 that is not listed here still holds a v1 seal, so the vault needs one more rotation.
   */
  sealed2?: string[];
}

/** The state of one member's key against the roster. */
export type MemberCheck = "self" | "checked" | "changed" | "unchecked";

const KEY_RE = /^[A-Za-z0-9_-]{43,2000}$/;
const HOWS: readonly PinHow[] = ["code+voice", "code", "upgrade", "service"];

export const emptyRoster = (): VaultRoster => ({ v: 1, kind: "roster", members: {} });

/** Reads a decrypted roster body; anything malformed is dropped (an entry that does not parse counts as not checked). */
export function parseRoster(b: unknown): VaultRoster {
  const out = emptyRoster();
  if (!b || typeof b !== "object") return out;
  const m = (b as { members?: unknown }).members;
  if (!m || typeof m !== "object" || Array.isArray(m)) return out;
  const s2 = (b as { sealed2?: unknown }).sealed2;
  if (Array.isArray(s2)) out.sealed2 = [...new Set(s2.filter((x): x is string => typeof x === "string" && ID_RE.test(x)))];
  for (const [id, p] of Object.entries(m as Record<string, unknown>)) {
    if (!ID_RE.test(id) || !p || typeof p !== "object") continue;
    const x = p as Record<string, unknown>;
    const pk1 = typeof x.pk1 === "string" && KEY_RE.test(x.pk1) ? x.pk1 : null;
    const pk2 = typeof x.pk2 === "string" && KEY_RE.test(x.pk2) ? x.pk2 : null;
    if (!pk1 && !pk2) continue;
    out.members[id] = {
      pk1,
      pk2,
      checked_by: typeof x.checked_by === "string" && ID_RE.test(x.checked_by) ? x.checked_by : null,
      checked_at: typeof x.checked_at === "number" && Number.isFinite(x.checked_at) ? x.checked_at : 0,
      how: HOWS.includes(x.how as PinHow) ? (x.how as PinHow) : "code",
    };
  }
  return out;
}

/**
 * The state of a member's listed key. `ownKey` is this device's own public key (derived from its
 * private key, never from the server): this account's own row is "self" when the server lists that key.
 *
 * #1763 (PQ_SHARING.md §2.3): a pin with an X-Wing key (`pk2`, from a v2 contact code, a fingerprint v2
 * compared aloud, or the member's own upgrade) is compared with the listed v2 key only — that is the key
 * the fingerprint shows and the one a rotation seals to; a v1 pin is compared with the listed v1 key.
 * `listedKey2` / `ownKey2` are the v2 keys (null when there is none).
 */
export function memberCheck(
  accountId: string,
  listedKey: string,
  pin: RosterPin | undefined,
  me: string,
  ownKey: string | null,
  listedKey2: string | null = null,
  ownKey2: string | null = null,
): MemberCheck {
  if (accountId === me) {
    if (ownKey === null) return "unchecked";
    if (listedKey !== ownKey) return "changed";
    return ownKey2 && listedKey2 && listedKey2 !== ownKey2 ? "changed" : "self";
  }
  if (!pin || !pin.checked_by) return "unchecked";
  if (pin.pk2) return pin.pk2 === listedKey2 ? "checked" : "changed";
  if (!pin.pk1) return "unchecked";
  return pin.pk1 === listedKey ? "checked" : "changed";
}
