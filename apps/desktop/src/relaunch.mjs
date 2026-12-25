// #3220: the whole app is started again when reloading the page no longer helps (app.js, served from inside the app,
// never runs). Kept apart from Electron so the limit can be tested with plain Node.

/** At most this many restarts within the window: a fault a restart does not cure must not loop. */
export const RELAUNCH_MAX = 2;
export const RELAUNCH_WINDOW_MS = 60 * 60_000;

/** `past` = the times (ms) of earlier restarts. Returns {allowed, times}: the list to keep, with `now` added when allowed. */
export function relaunchPlan(past, now) {
  const recent = (Array.isArray(past) ? past : []).filter((t) => Number.isFinite(t) && t <= now && now - t < RELAUNCH_WINDOW_MS);
  const allowed = recent.length < RELAUNCH_MAX;
  return { allowed, times: allowed ? [...recent, now] : recent };
}
