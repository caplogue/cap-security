// Builds the package for the Microsoft Store (release/cap-security-store-<store version>-x64.appx).
// - The Store version is worked out from the app's version (scripts/store-version.mjs); nothing
//   else changes: package.json, the app's own version and the operator's own downloads stay.
// - When release/win-unpacked holds this same app version (the signed build that is distributed),
//   that folder is wrapped as it is. Otherwise the app is built first (needs CAP_VAULT_ORIGIN).
// - The package is left unsigned: the Store signs it after review.
// - The last Store version built is kept in build/appx/store-version.json; a build that would go
//   back is refused, a rebuild of the same version is allowed.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { extractFile } from "@electron/asar";
import { goesBack, storeVersion } from "./store-version.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const version = storeVersion(pkg.version);
const lastFile = join(root, "build", "appx", "store-version.json");
const last = existsSync(lastFile) ? JSON.parse(readFileSync(lastFile, "utf8")) : {};
const back = goesBack(version, last.store);
if (back) throw new Error(back);

const run = (args, env = {}) => {
  const r = spawnSync(process.execPath, args, { cwd: root, stdio: "inherit", env: { ...process.env, ...env } });
  if (r.status !== 0) throw new Error(`failed (${r.status}): ${args.join(" ")}`);
};

const unpacked = join(root, "release", "win-unpacked");
const asar = join(unpacked, "resources", "app.asar");
let packed = "";
try {
  packed = JSON.parse(extractFile(asar, "package.json").toString("utf8")).version;
} catch {
  packed = "";
}
const cli = createRequire(import.meta.url).resolve("electron-builder/cli.js");
const args = [cli, "--win", "appx", `-c.extraMetadata.version=${version}`, "-c.appx.artifactName=cap-security-store-${version}-${arch}.${ext}"];
if (packed === pkg.version) {
  console.log(`wrapping release/win-unpacked (app ${packed}) as Store version ${version}.0`);
  args.push("--prepackaged", unpacked);
} else {
  console.log(`release/win-unpacked is ${packed || "missing"}, not ${pkg.version}: building the app first`);
  run([join(root, "scripts", "copy-web.mjs")]);
}
// CAP_SIGN_DLIB off: the Store package is not signed by us
run(args, { CAP_SIGN_DLIB: "" });
const out = join(root, "release", `cap-security-store-${version}-x64.appx`);
if (!existsSync(out)) throw new Error(`the package was not written: ${out}`);
writeFileSync(lastFile, JSON.stringify({ app: pkg.version, store: `${version}.0` }, null, 2) + "\n");
console.log(out);
