// #5163: a production run-through whose requests carry no working x-cap-selftest mark is counted into the operator's
// "refusals rose" alert (refused_hour, #3369): its 401s and 403s asked for on purpose look like someone guessing.
// So a run against a real server stops before its first request unless the mark will hold:
//   - ADMIN_TOKEN is set (selftest.mjs makes the mark from it), and
//   - it is one of the test- keys of ADMIN_TOKENS (the server ignores a mark made from any other key).
// The second is checked against the operator's own key store (tok.py, as prod-suite reads test-smoke); where there
// is no tok.py (someone else's server and keys) there is nothing to check against and the run goes on.
// CAP_COUNT_OK=1 (prod-suite --count-ok) runs anyway: only when being counted is what is wanted.
// No side effects on import; selftest.mjs and prod-suite.mjs call it.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const clients = join(here, "..", "..", "..", "..");
const py = process.platform === "win32" ? "python" : "python3";
const sha = (s) => createHash("sha256").update(s).digest("hex");

const tokPy = () => [join(homedir(), "scripts", "tok.py"), join(clients, "_claude", "pc-scripts", "tok.py")].find(existsSync);

/** The test- keys of ADMIN_TOKENS from the operator's key store: [{ name, token }], [] when it cannot be read,
 *  null when there is no tok.py here. Never printed. */
export function testKeys() {
  const tok = tokPy();
  if (!tok) return null;
  const code = `import sys,json;sys.path.insert(0,${JSON.stringify(dirname(tok))});from tok import tok
print(json.dumps([{'name':k['name'],'token':k['token']} for k in json.loads(tok('cap-security-admin-tokens','keys')) if k['name'].startswith('test-')]),end='')`;
  try {
    return JSON.parse(execFileSync(py, ["-c", code], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));
  } catch {
    return [];
  }
}

/** The test-smoke key (what prod-suite runs with), or "". */
export const smokeKey = () => testKeys()?.find((k) => k.name === "test-smoke")?.token ?? "";

const loopback = (base) => {
  try {
    return ["localhost", "127.0.0.1", "[::1]"].includes(new URL(base).hostname);
  } catch {
    return true;
  }
};

/** What prod-suite hands its steps so they do not read the key store again: bound to the key it checked. */
export const checkedStamp = (token) => sha(`cap-selftest-checked:${sha(token)}`);

/**
 * Why this run would be counted into refused_hour, or "" when its mark holds (or the server is a local one, or the
 * caller said CAP_COUNT_OK=1). `keys`: testKeys() already read, to check several things with one read.
 */
export function countedProblem(base, token, keys) {
  if (!base || loopback(base) || process.env.CAP_COUNT_OK === "1") return "";
  if (!token) return "no ADMIN_TOKEN: nothing marks this run's requests (x-cap-selftest)";
  if (process.env.CAP_SELFTEST_CHECKED === checkedStamp(token)) return "";
  const list = keys === undefined ? testKeys() : keys;
  if (list === null) return ""; // no key store here: not the operator's machine
  if (!list.length) return "the test- keys could not be read (tok.py), so the mark cannot be checked";
  if (!list.some((k) => k.token === token)) return "ADMIN_TOKEN is not a test- key of ADMIN_TOKENS: the server ignores its x-cap-selftest mark";
  return "";
}

/** Stops the process (exit 2) when the run would be counted. */
export function stopIfCounted(base, token, keys) {
  const why = countedProblem(base, token, keys);
  if (!why) return;
  console.error(
    `STOPPED  this run would be counted into the operator's "refusals rose" alert: ${why}.\n` +
      "         Run it with a test- key in ADMIN_TOKEN (prod-suite.mjs reads test-smoke by itself), or, only when being\n" +
      "         counted is wanted, with --count-ok (prod-suite.mjs) / CAP_COUNT_OK=1.",
  );
  process.exit(2);
}
