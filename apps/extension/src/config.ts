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

/** #2446: storage.session key of the popup's unsaved new login (cleared on save and on lock). */
export const NEW_LOGIN_DRAFT_KEY = "newLoginDraft";
/** #2446: a draft older than this is not restored. */
export const NEW_LOGIN_DRAFT_MS = 30 * 60_000;
/** #2446: the same new login sent again within this time (a double click) returns the first save. */
export const CREATE_REPEAT_MS = 10_000;
