// The version the Microsoft Store package carries.
// The Store refuses a package whose first number is 0 and wants the fourth to be 0
// (Microsoft Learn, "App package requirements for MSIX app"). The app is still 0.x, so the Store
// package gets the app's version with the first number raised by one: 0.42.1 -> 1.42.1.0.
// The rule is the same for every later version (1.0.0 -> 2.0.0.0), so a newer app version always
// gives a higher Store version and the number never goes back. The version shown in the app and
// the operator's download page (appversion.ts) stay as they are.
const MAX = 65535; // each part of an MSIX version is 16 bits

export function parts(version) {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(version).trim());
  if (!m) throw new Error(`not a plain x.y.z version: ${version}`);
  return m.slice(1).map(Number);
}

/** The three-part version given to electron-builder (it adds the fourth ".0"). */
export function storeVersion(appVersion) {
  const [a, b, c] = parts(appVersion);
  const out = [a + 1, b, c];
  if (out.some((n) => n > MAX)) throw new Error(`a part of the version is over ${MAX}: ${appVersion}`);
  return out.join(".");
}

/** <0, 0, >0 like a sort function. Takes x.y.z or x.y.z.w. */
export function compare(a, b) {
  const pa = String(a).split(".").map(Number);
  const pb = String(b).split(".").map(Number);
  for (let i = 0; i < 4; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}

/** Why this Store version may not be built after `last` (the last one built), or "" when it may. */
export function goesBack(next, last) {
  if (!last) return "";
  return compare(next, last) < 0 ? `the Store version would go back: ${last} -> ${next}` : "";
}
