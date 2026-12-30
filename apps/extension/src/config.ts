// Extension settings. Nothing deployment-specific lives here: the instance URL
// and email are entered by the user on the options page.

/**
 * #5169: storage.local key: lock after this many minutes away from the computer. Absent or 0 = never (the
 * default): the vault stays open until the person locks it, also when the browser or the computer restarts.
 */
export const LOCK_AFTER_KEY = "lockAfter";
/** The choices of the settings page, in minutes (0 = never). */
export const LOCK_AFTER_CHOICES = [0, 5, 15, 30, 60, 240] as const;
/** Minutes from the stored value; anything that is not one of the choices counts as never. */
export const lockAfterOf = (v: unknown): number => (LOCK_AFTER_CHOICES as readonly unknown[]).includes(v) ? (v as number) : 0;
/** The browser calls the computer "active" when there was input within this many seconds. */
export const IDLE_DETECTION_SECONDS = 60;
/** Clear a copied secret from the clipboard after this long. */
export const CLIPBOARD_CLEAR_MS = 30 * 1000;
/** Default length of generated passwords. */
export const GENERATE_LENGTH = 20;
/** While unlocked, touch an extension API this often so Chrome does not stop the worker early. */
export const KEEPALIVE_MS = 20 * 1000;

/** #2446: storage.session key of the popup's unsaved new login (cleared on save and on lock). */
export const NEW_LOGIN_DRAFT_KEY = "newLoginDraft";
/** #2446: a draft older than this is not restored. */
export const NEW_LOGIN_DRAFT_MS = 30 * 60_000;
/** #2446: the same new login sent again within this time (a double click) returns the first save. */
export const CREATE_REPEAT_MS = 10_000;
