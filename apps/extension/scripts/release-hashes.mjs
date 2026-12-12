// Adds the hash lists of a signed release to src/release-hashes.json (監査 T-13),
// after checking their Sigstore signatures the way the desktop app does
// (apps/desktop/src/sigstore.mjs: certificate chain, release workflow identity,
// signature, transparency log).
//
//   node apps/extension/scripts/release-hashes.mjs <dir with the release files and trusted_root.json> <tag> [owner/repo]
//
// <dir> holds build.json(.sigstore.json) and/or build-hosted.json(.sigstore.json)
// as downloaded from the release, and Sigstore's trusted_root.json
// (e.g. `cosign trusted-root create` or the sigstore TUF repository).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyBuildSignature } from "../../desktop/src/sigstore.mjs";

const [dir, tag, repo = "caplogue/cap-security"] = process.argv.slice(2);
if (!dir || !/^v\d+\.\d+\.\d+/.test(tag ?? "")) {
  console.error("usage: release-hashes.mjs <release dir> <vX.Y.Z> [owner/repo]");
  process.exit(2);
}
const out = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "release-hashes.json");
const root = JSON.parse(readFileSync(join(dir, "trusted_root.json"), "utf8"));
const lists = [];
for (const name of ["build.json", "build-hosted.json"]) {
  if (!existsSync(join(dir, name))) continue;
  const raw = readFileSync(join(dir, name));
  const r = verifyBuildSignature(raw, JSON.parse(readFileSync(join(dir, `${name}.sigstore.json`), "utf8")), root, repo);
  if (!r.identity.endsWith(`@refs/tags/${tag}`)) throw new Error(`${name} was signed for ${r.identity}, not ${tag}`);
  const l = JSON.parse(raw.toString("utf8"));
  lists.push({ "index.html": l["index.html"], "app.js": l["app.js"] });
  console.log(`${name}: signed by ${r.identity}`);
}
if (!lists.length) throw new Error(`no build.json or build-hosted.json in ${dir}`);
const cur = JSON.parse(readFileSync(out, "utf8"));
const releases = (cur.releases ?? []).filter((r) => r.tag !== tag);
releases.unshift({ tag, lists });
// the extension carries the newest few: older servers are gone by the time it ships
writeFileSync(out, JSON.stringify({ releases: releases.slice(0, 10) }, null, 2) + "\n");
console.log(`src/release-hashes.json: ${tag} added (${releases.length > 10 ? 10 : releases.length} releases)`);
