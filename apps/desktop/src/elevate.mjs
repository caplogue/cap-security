// #3258: the installed app started "as administrator" (from an administrator terminal or installer) is started again
// with the usual rights. On 2026-12-24 the app ran elevated when Windows' security windows (which are not elevated)
// opened behind it. Kept apart from Electron so the decision can be tested with plain Node.
import { relaunchPlan } from "./relaunch.mjs";

/** `groups` = the output of `whoami /groups`: the integrity level High or System means elevated. */
export const isElevated = (groups) => /\bS-1-16-(12288|16384)\b/.test(String(groups));

/**
 * Returns true when another copy with the usual rights was started and this one has to end.
 * False: stay as we are (not elevated, or it cannot be done safely; the reason goes to `log`).
 * `past` / `save` keep the limit: where Explorer itself runs elevated (UAC off) the new copy is elevated again,
 * and without a limit the app would start itself for ever.
 */
export function deElevate({ groups, past, now, save, release, reclaim, launch, log }) {
  if (!isElevated(groups())) return false;
  const plan = relaunchPlan(past(), now);
  if (!plan.allowed) return log("elevated", "stays (restart limit)"), false;
  try {
    save(plan.times);
  } catch (e) {
    return log("elevated", "stays (restart count not saved)", String(e?.code ?? e)), false;
  }
  // the new copy would be turned away while this one holds the single-instance lock
  release();
  const error = launch();
  if (error) {
    reclaim();
    return log("elevated", "stays (restart failed)", String(error?.code ?? error)), false;
  }
  log("elevated", "restarting with the usual rights");
  return true;
}
