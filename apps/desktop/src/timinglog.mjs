// #3355 (点検書 P12・設計 D8): the vault page's unlock times go into <userData>/passkey.log as one line,
// `unlock <way in> total=… prelogin=… kdf=… … rt=… nvaults=… nitems=… place=local-NRT` (apps/web/src/ui/timing.ts).
// Only a line of that exact form is written: step names and numbers, and the Worker's placement. Nothing the page
// could slip in (an email, an id, a URL) gets through, and the line is never sent anywhere.
import { appendFileSync, statSync, writeFileSync } from "node:fs";

export const UNLOCK_LINE_MAX = 400;
const UNLOCK_LINE = /^unlock (?:signin|unlock|passkey|kept|offline)(?: [a-z_]{1,12}=\d{1,9}){1,24}(?: place=[a-z]{1,12}(?:-[A-Z]{3})?)?$/;

/** The line to write, or null when it is not an unlock-times line. */
export function unlockLine(line) {
  return typeof line === "string" && line.length <= UNLOCK_LINE_MAX && UNLOCK_LINE.test(line) ? line : null;
}

/** Appends `<ISO time> <text>` to the log file; a file over `cap` bytes is emptied first. Never throws. */
export function appendLogLine(file, text, cap = 256 * 1024, now = new Date()) {
  try {
    let size = 0;
    try {
      size = statSync(file).size;
    } catch {}
    if (size > cap) writeFileSync(file, "");
    appendFileSync(file, `${now.toISOString()} ${text}\n`);
  } catch {}
}
