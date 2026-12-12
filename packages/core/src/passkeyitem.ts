// A site passkey kept in an item body (body.passkey, StoredPasskey in passkey.ts), as the screens see it.
// What leaves this module never holds the private key: the vault screens show these fields only.
import type { ItemBody } from "./client.ts";

/** What a screen may show of a stored passkey. */
export interface PasskeyView {
  rpId: string;
  userName: string;
  userDisplayName: string;
  created_at: number | null;
  last_used_at: number | null;
  /** #1668: when the site said it no longer accepts this passkey (WebAuthn Signal API); null = never */
  unknown_at: number | null;
}

const rec = (b: ItemBody | Record<string, unknown> | null | undefined): Record<string, unknown> | null => {
  const p = (b as Record<string, unknown> | null | undefined)?.passkey;
  return p && typeof p === "object" && typeof (p as Record<string, unknown>).rpId === "string" && typeof (p as Record<string, unknown>).privateKey === "string"
    ? (p as Record<string, unknown>)
    : null;
};
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);
const text = (v: unknown): string => (typeof v === "string" ? v : "");

/** True when the item holds a site passkey. */
export const hasPasskey = (b: ItemBody | Record<string, unknown> | null | undefined): boolean => rec(b) !== null;

/** The passkey's site, user and dates, or null. Never the private key, the credential id or the user handle. */
export function passkeyView(b: ItemBody | Record<string, unknown> | null | undefined): PasskeyView | null {
  const p = rec(b);
  if (!p) return null;
  return {
    rpId: text(p.rpId), userName: text(p.userName), userDisplayName: text(p.userDisplayName), created_at: num(p.created_at), last_used_at: num(p.last_used_at),
    unknown_at: num(p.unknown_at),
  };
}

/** The body without its passkey (the item, its password and the rest stay). */
export function withoutPasskey(b: ItemBody): ItemBody {
  const { passkey: _gone, ...rest } = b;
  return rest as ItemBody;
}

/** The body with the passkey's last use set to `now`; the body itself is not changed. Null when it holds no passkey. */
export function passkeyUsed(b: ItemBody, now: number): ItemBody | null {
  const p = rec(b);
  if (!p) return null;
  return { ...b, passkey: { ...p, last_used_at: now } };
}

/**
 * #1668: what a site told the browser through the WebAuthn Signal API (rpId already checked against the
 * page's origin by the caller). ids, credentialId and userHandle are base64url as WebAuthn gives them.
 */
export type PasskeySignal =
  | { kind: "unknown"; rpId: string; credentialId: string }
  | { kind: "accepted"; rpId: string; userHandle: string; ids: readonly string[] }
  | { kind: "user"; rpId: string; userHandle: string; name: string; displayName: string };

/**
 * The body after a site's signal, or null when this item is not concerned or nothing changes.
 * A passkey the site no longer accepts is only marked (unknown_at), never removed: a site's mistake
 * must not delete the person's way in. "accepted" clears the mark again for the ids it lists.
 * "user" renames the passkey's user (userName / userDisplayName) and nothing else of the item.
 */
export function applyPasskeySignal(b: ItemBody, s: PasskeySignal, now: number): ItemBody | null {
  const p = rec(b);
  if (!p || p.rpId !== s.rpId) return null;
  const put = (pk: Record<string, unknown>): ItemBody => ({ ...b, passkey: pk } as ItemBody);
  const unmarked = () => {
    const { unknown_at: _gone, ...rest } = p;
    return rest;
  };
  switch (s.kind) {
    case "unknown":
      if (p.credentialId !== s.credentialId || num(p.unknown_at)) return null;
      return put({ ...p, unknown_at: now });
    case "accepted": {
      if (p.userHandle !== s.userHandle) return null;
      const listed = s.ids.includes(text(p.credentialId));
      if (listed) return num(p.unknown_at) ? put(unmarked()) : null;
      return num(p.unknown_at) ? null : put({ ...p, unknown_at: now });
    }
    case "user":
      if (p.userHandle !== s.userHandle) return null;
      if (p.userName === s.name && p.userDisplayName === s.displayName) return null;
      return put({ ...p, userName: s.name, userDisplayName: s.displayName });
  }
}
