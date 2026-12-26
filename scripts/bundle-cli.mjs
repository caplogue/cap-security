#!/usr/bin/env node
// Build the installable CLI package of a release (#4380): cap and cap-mcp, each bundled into one file with
// @cap/core inside (esbuild), in a package that asks npm for nothing but @napi-rs/keyring (the OS credential
// store is a native module and cannot be bundled). Nothing is fetched from the npm registry under @cap/*.
//
//   node scripts/bundle-cli.mjs <out-dir>
//
// Writes <out-dir>/cap-security-cli-<version>.tgz and the same file as <out-dir>/cap-security-cli.tgz
// (a fixed name, so releases/latest/download/cap-security-cli.tgz always points at the newest one).
// Install: npm install -g https://github.com/caplogue/cap-security/releases/latest/download/cap-security-cli.tgz
import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const out = resolve(process.argv[2] ?? join(ROOT, "dist-cli"));
const read = (p) => JSON.parse(readFileSync(join(ROOT, p), "utf8"));
const cli = read("apps/cli/package.json");
const core = read("packages/core/package.json");
const KEYRING = "@napi-rs/keyring";
const keyringVersion = core.dependencies?.[KEYRING];
if (!keyringVersion) throw new Error(`${KEYRING} is not in packages/core/package.json`);

const pkgDir = mkdtempSync(join(tmpdir(), "cap-cli-"));
const binDir = join(pkgDir, "bin");
mkdirSync(binDir);

// CommonJS dependencies inside an ES module bundle still call require(): give them one
const banner = 'import { createRequire as __capRequire } from "node:module"; const require = __capRequire(import.meta.url);';
for (const [name, entry] of [["cap", "apps/cli/src/cap.ts"], ["cap-mcp", "apps/mcp-local/src/index.ts"]]) {
  const r = await build({
    entryPoints: [join(ROOT, entry)],
    outfile: join(binDir, `${name}.mjs`),
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    external: [KEYRING],
    banner: { js: banner },
    legalComments: "inline",
    metafile: true,
    logLevel: "warning",
  });
  const inputs = Object.keys(r.metafile.inputs);
  if (!inputs.some((f) => f.includes("packages/core/src/"))) throw new Error(`${name}: @cap/core is not inside the bundle`);
}

writeFileSync(join(pkgDir, "package.json"), JSON.stringify({
  name: "cap-security-cli",
  version: cli.version,
  description: "CAP SECURITY command line (cap) and local MCP server (cap-mcp)",
  type: "module",
  license: "GPL-3.0-only",
  homepage: "https://github.com/caplogue/cap-security",
  bin: { cap: "bin/cap.mjs", "cap-mcp": "bin/cap-mcp.mjs" },
  engines: { node: ">=22" },
  dependencies: { [KEYRING]: keyringVersion },
}, null, 2) + "\n");
copyFileSync(join(ROOT, "apps/cli/LICENSE"), join(pkgDir, "LICENSE"));

// the package must not ask for anything under @cap/ (that name on the registry is not ours)
const deps = Object.keys(JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")).dependencies);
if (deps.some((d) => d.startsWith("@cap/"))) throw new Error("the package depends on @cap/*");

mkdirSync(out, { recursive: true });
const file = execFileSync("npm", ["pack", "--pack-destination", out], { cwd: pkgDir, encoding: "utf8" }).trim().split("\n").pop();
const named = join(out, `cap-security-cli-${cli.version}.tgz`);
renameSync(join(out, file), named);
copyFileSync(named, join(out, "cap-security-cli.tgz"));
rmSync(pkgDir, { recursive: true, force: true });
console.log(named);
