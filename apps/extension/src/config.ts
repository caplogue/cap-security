// Extension settings. Nothing deployment-specific lives here: the instance URL
// and email are entered by the user on the options page.

/** Lock after this long without the user touching the extension (popup, fill, shortcut). */
export const AUTO_LOCK_MS = 15 * 60 * 1000;
/** Also lock when the OS reports this many seconds without input (chrome.idle). */
export const IDLE_DETECTION_SECONDS = 15 * 60;
/** Clear a copied secret from the clipboard after this long. */
export const CLIPBOARD_CLEAR_MS = 30 * 1000;
/** Default length of generated passwords. */
export const GENERATE_LENGTH = 20;
/** While unlocked, touch an extension API this often so Chrome does not stop the worker early. */
export const KEEPALIVE_MS = 20 * 1000;
