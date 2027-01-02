// #5728: writes update-linux.json for a release (stdout): the version and, for the AppImage and the .deb in <dir>,
// the download URL of the release and the SHA-256. The release workflow signs it (cosign keyless); the installed
// app checks that signature, then the SHA-256 of what it downloads (src/updater.mjs).
//   node scripts/update-list.mjs <dir> <tag v1.2.3> <owner/repo>
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [dir, tag, repo] = process.argv.slice(2);
if (!dir || !/^v\d+\.\d+\.\d+$/.test(tag ?? "") || !/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repo ?? "")) {
  console.error("usage: node scripts/update-list.mjs <dir> <v1.2.3> <owner/repo>");
  process.exit(2);
}
const files = readdirSync(dir);
const one = (re) => {
  const hit = files.filter((f) => re.test(f));
  if (hit.length !== 1) throw new Error(`expected one file matching ${re} in ${dir}, found ${hit.length}`);
  const name = hit[0];
  return { name, url: `https://github.com/${repo}/releases/download/${tag}/${encodeURIComponent(name)}`, sha256: createHash("sha256").update(readFileSync(join(dir, name))).digest("hex") };
};
process.stdout.write(JSON.stringify({ version: tag.slice(1), appimage: one(/\.AppImage$/), deb: one(/\.deb$/) }, null, 1) + "\n");
