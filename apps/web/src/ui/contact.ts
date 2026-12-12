// #1763 (PQ_SHARING.md §2.3): what the screens that take a contact code say about it.

import { ApiError, ContactKeyMismatch, OldKeyMembers } from "@cap/core";

/** #1763: shown for a v1 contact code (an app from before the post-quantum keys). */
export const OLD_KEY_NOTICE = "This contact uses an old key. Ask them to update the app.";

/** #1765 (phase 3): a vault whose people all use the new keys takes no old contact code. */
export const V1_OFF_NOTICE = "This vault takes only new keys. Nothing was sent. Ask them to update the app, then add them with their new contact code.";

/** #1763: why a contact code was refused, for the screens that take one. */
export function contactError(e: unknown, fallback: (e: unknown) => string): string {
  if (e instanceof ContactKeyMismatch) return "The server answered with a key that does not match this contact code. Nothing was sent. Ask them to read their contact code to you and try again; if it happens again, the server may be trying to read your vault.";
  if (e instanceof ApiError && e.status === 404) return "No account matches this contact code. Ask them to copy it again.";
  if (e instanceof OldKeyMembers || (e instanceof ApiError && e.body.code === "v1_off")) return V1_OFF_NOTICE;
  return fallback(e);
}
