// Web vault settings. Nothing deployment-specific lives here: the vault always
// talks to the origin it was served from, and the display name comes from the
// server (`APP_NAME` via /api/health).

/** Lock the vault after this long without a key press, click or touch. */
export const AUTO_LOCK_MS = 15 * 60 * 1000;
/** Clear a copied password from the clipboard after this long. */
export const CLIPBOARD_CLEAR_MS = 30 * 1000;
/** Minimum master password length accepted when creating an account. */
export const MIN_MASTER_PASSWORD = 12;
/** Default length of generated passwords. */
export const GENERATE_LENGTH = 20;
