// #3395 (4): a release of the extension must carry the signed hash lists of the web vault
// (src/release-hashes.json, filled by scripts/release-hashes.mjs). A copy built without them knows
// no release, so it can never say the vault's code is a signed one (0.10.3 went out with "releases": []).
// build.mjs calls this when CAP_RELEASE=1 (release.yml sets it); a dev build is not stopped.

/** Throws unless the json holds at least one release with a list of index.html and app.js hashes. */
export function assertReleaseLists(json) {
  const rel = Array.isArray(json?.releases) ? json.releases : [];
  const isHash = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
  const good = rel.filter((r) => typeof r?.tag === "string" && Array.isArray(r.lists) && r.lists.some((l) => isHash(l?.["index.html"]) && isHash(l?.["app.js"])));
  if (!good.length) {
    throw new Error(
      "src/release-hashes.json has no signed release: the extension would check the vault's code against nothing. Add the latest release's lists first (node apps/extension/scripts/release-hashes.mjs <dir> <tag>).",
    );
  }
  return good.length;
}
