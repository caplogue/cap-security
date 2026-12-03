// Password history (v0.30): when a login's password changes, the old one is kept
// in the item body (so it is encrypted with the rest of the item), newest first,
// up to PW_HISTORY_MAX entries. It travels with exports and is read from
// Bitwarden's passwordHistory on import.
import type { ItemBody } from "./client.ts";

export const PW_HISTORY_MAX = 10;

export interface PasswordHistoryEntry {
  password: string;
  /** when this password stopped being the item's password (ms since epoch) */
  changed_at: number;
}

/** The history stored in a body, cleaned: only well-formed entries, newest first, at most PW_HISTORY_MAX. */
export function passwordHistory(body: ItemBody | null | undefined): PasswordHistoryEntry[] {
  const raw = body?.password_history;
  if (!Array.isArray(raw)) return [];
  const out: PasswordHistoryEntry[] = [];
  for (const e of raw) {
    if (!e || typeof e !== "object") continue;
    const { password, changed_at } = e as Record<string, unknown>;
    if (typeof password !== "string" || !password) continue;
    out.push({ password, changed_at: typeof changed_at === "number" && Number.isFinite(changed_at) ? changed_at : 0 });
  }
  return out.sort((a, b) => b.changed_at - a.changed_at).slice(0, PW_HISTORY_MAX);
}

/**
 * The body to save when `next` replaces `prev`: if the password changed (or was
 * removed), the old password goes to the front of the history. The history in
 * `prev` is kept even if `next` was built without it. The password in use is
 * never also kept in the history (a password that comes back leaves the list).
 */
export function withPasswordHistory(prev: ItemBody | null | undefined, next: ItemBody, now = Date.now()): ItemBody {
  const kept = passwordHistory(next.password_history !== undefined ? next : prev);
  const old = typeof prev?.password === "string" ? prev.password : "";
  const cur = typeof next.password === "string" ? next.password : "";
  // the password in use is never also in the history (e.g. after "Use" on an old one)
  const rest = kept.filter((e) => e.password !== cur && e.password !== old);
  const list = old && old !== cur ? [{ password: old, changed_at: now }, ...rest] : kept.filter((e) => e.password !== cur);
  const out: ItemBody = { ...next };
  if (list.length) out.password_history = list.slice(0, PW_HISTORY_MAX);
  else delete out.password_history;
  return out;
}

/** Drops the history (the "Clear history" button). */
export function withoutPasswordHistory(body: ItemBody): ItemBody {
  const { password_history: _gone, ...rest } = body;
  return rest as ItemBody;
}
