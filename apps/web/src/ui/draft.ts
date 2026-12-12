// The new-item draft kept across the alias settings page (title and URL only).
//
// It is item data in plain text, so it lives in sessionStorage only while the vault is open:
// lockVault and signOut (autolock.ts) forget it (ASVS V14.3.1・#1494).
export const DRAFT_KEY = "cap.itemDraft";

export function saveDraft(d: { title: string; url: string }): void {
  try {
    sessionStorage.setItem(DRAFT_KEY, JSON.stringify(d));
  } catch {}
}

export function takeDraft(): { title?: string; url?: string } | null {
  let raw: string | null = null;
  try {
    raw = sessionStorage.getItem(DRAFT_KEY);
    sessionStorage.removeItem(DRAFT_KEY);
  } catch {}
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function forgetDraft(): void {
  try {
    sessionStorage.removeItem(DRAFT_KEY);
  } catch {}
}
