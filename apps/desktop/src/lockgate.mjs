// #3348: Windows raises lock-screen twice, 30 ms apart, and each one reloaded the vault page: the second
// reload cut the first one off. While a lock reload is under way a second lock only leaves a line in the log.
// Kept apart from Electron so it can be tested with plain Node.

/** A lock reload that has not reported back after this long no longer holds a new lock off. */
export const LOCK_RELOAD_MAX_MS = 3000;

/**
 * begin(): true when the page must be reloaded now (and the reload is then under way), false when a
 * lock reload is already under way. done(): the reloaded page is there (or its load failed).
 * A lock is never skipped for a page that could hold keys: the gate opens as soon as the new page exists,
 * and by itself after LOCK_RELOAD_MAX_MS.
 */
export function lockGate({ now = Date.now, maxMs = LOCK_RELOAD_MAX_MS } = {}) {
  let since = null;
  return {
    begin() {
      const t = now();
      if (since !== null && t >= since && t - since < maxMs) return false;
      since = t;
      return true;
    },
    done() {
      since = null;
    },
  };
}
