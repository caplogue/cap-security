// Adds the hash lists of a signed release to src/release-hashes.json (監査 T-13),
// after checking their Sigstore signatures the way the desktop app does
// (apps/desktop/src/sigstore.mjs: certificate chain, release workflow identity,
// signature, transparency log). A list that does not verify throws before
// anything is written: the json is left as it was.
//
//   node apps/extension/scripts/release-hashes.mjs <dir with the release files and trusted_root.json> <tag> [owner/repo] [--out <json>]
//
// <dir> holds build.json(.sigstore.json) and/or build-hosted.json(.sigstore.json)
// as downloaded from the release, and Sigstore's trusted_root.json
// (`gh attestation trusted-root`, the line naming rekor.sigstore.dev).
// release.yml runs this on the previous release before building the extension (#3502).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyBuildSignature } from "../../desktop/src/sigstore.mjs";

export const DEFAULT_OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "release-hashes.json");

/** Checks every list of the release in `dir` and only then puts them first in `out` (the newest ten kept). */
export function addRelease({ dir, tag, repo = "caplogue/cap-security", out = DEFAULT_OUT, verify = verifyBuildSignature, log = console.log }) {
  if (!dir || !/^v\d+\.\d+\.\d+/.test(tag ?? "")) throw new Error("usage: release-hashes.mjs <release dir> <vX.Y.Z> [owner/repo] [--out <json>]");
  const root = JSON.parse(readFileSync(join(dir, "trusted_root.json"), "utf8"));
  const lists = [];
  for (const name of ["build.json", "build-hosted.json"]) {
    if (!existsSync(join(dir, name))) continue;
    const raw = readFileSync(join(dir, name));
    const r = verify(raw, JSON.parse(readFileSync(join(dir, `${name}.sigstore.json`), "utf8")), root, repo);
    if (!r.identity.endsWith(`@refs/tags/${tag}`)) throw new Error(`${name} was signed for ${r.identity}, not ${tag}`);
    const l = JSON.parse(raw.toString("utf8"));
    const isHash = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
    if (!isHash(l["index.html"]) || !isHash(l["app.js"])) throw new Error(`${name} has no hashes of index.html and app.js`);
    lists.push({ "index.html": l["index.html"], "app.js": l["app.js"] });
    log(`${name}: signed by ${r.identity}`);
  }
  if (!lists.length) throw new Error(`no build.json or build-hosted.json in ${dir}`);
  const cur = JSON.parse(readFileSync(out, "utf8"));
  const releases = (cur.releases ?? []).filter((r) => r.tag !== tag);
  releases.unshift({ tag, lists });
  // the extension carries the newest few: older servers are gone by the time it ships
  const kept = releases.slice(0, 10);
  writeFileSync(out, JSON.stringify({ releases: kept }, null, 2) + "\n");
  log(`src/release-hashes.json: ${tag} added (${kept.length} releases)`);
  return kept;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const o = args.indexOf("--out");
  const out = o >= 0 ? args.splice(o, 2)[1] : DEFAULT_OUT;
  const [dir, tag, repo] = args;
  try {
    addRelease({ dir, tag, repo: repo || undefined, out });
  } catch (e) {
    console.error(e?.message ?? e);
    process.exit(/^usage/.test(e?.message ?? "") ? 2 : 1);
  }
}
