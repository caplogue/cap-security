// The list of what the hosted instance serves, taken only when it is the operator's own build (監査 T-13).
//
//   node apps/web/scripts/hosted-list.mjs --site <https://instance> (--build <build.json> | --expect <sha256>) [--out <file>]
//
// The extension compares the vault's index.html and app.js with the signed lists of the latest releases
// (apps/extension/src/integrity.ts). The hosted instance is redeployed far more often than versions are
// released, so after each deploy the release workflow signs what it serves as build-hosted.json. Signing
// whatever the instance answers would vouch for a changed server, so the list is taken only when
//
//   1. the instance's /build.json is byte for byte the build.json the operator built from the deployed
//      commit (--build: that file, as deploy.mjs leaves it in apps/web/dist; --expect: its SHA-256, as the
//      operator hands it to the workflow), and
//   2. every file it lists hashes to its entry when downloaded from the instance (verify-release.mjs).
//
// 0: the same; --out gets the instance's build.json. 1: it differs (nothing is written). 2: cannot check.
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verify } from "./verify-release.mjs";

const USAGE = "usage: hosted-list.mjs --site <https://instance> (--build <build.json> | --expect <sha256>) [--out <file>]";

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

export async function hostedList(o, log = console.log) {
  const site = o.site.replace(/\/+$/, "");
  const expect = o.build ? sha256(readFileSync(o.build)) : o.expect;
  if (!/^[0-9a-f]{64}$/.test(expect ?? "")) throw new Error("--expect must be a SHA-256 (64 hex digits)");
  const r = await fetch(`${site}/build.json`, { redirect: "error", headers: { "cache-control": "no-cache" } });
  if (!r.ok) throw new Error(`${site}/build.json answered ${r.status}`);
  const got = new Uint8Array(await r.arrayBuffer());
  const h = sha256(got);
  if (h !== expect) {
    log(`DIFFERS  ${site}/build.json hashes to ${h.slice(0, 16)}…, the build to ${expect.slice(0, 16)}…`);
    log("\nthe instance does not serve the operator's build: not signed.");
    return { status: 1 };
  }
  // the files themselves, against the list (a server could hand out an honest build.json with other files)
  const dir = mkdtempSync(join(tmpdir(), "cap-hosted-"));
  const tmp = join(dir, "build.json");
  writeFileSync(tmp, got);
  const lines = [];
  const status = await verify({ release: tmp, site, files: true }, (l) => lines.push(l)).finally(() => rmSync(dir, { recursive: true, force: true }));
  for (const l of lines) log(l);
  if (status !== 0) {
    log("\nthe instance's files differ from its build.json: not signed.");
    return { status: 1 };
  }
  if (o.out) writeFileSync(o.out, got);
  return { status: 0, list: JSON.parse(new TextDecoder().decode(got)) };
}

function args(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (["--site", "--build", "--expect", "--out"].includes(a)) o[a.slice(2)] = argv[++i];
    else if (a === "--help" || a === "-h") o.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

if (process.argv[1]?.endsWith("hosted-list.mjs")) {
  let o;
  try {
    o = args(process.argv.slice(2));
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    process.exit(2);
  }
  // https only, but a local test server may be plain http
  if (o.help || !o.site || !(/^https:\/\/[a-z0-9.-]+\/?$/.test(o.site) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\/?$/.test(o.site)) || !(o.build || o.expect)) {
    console.error(USAGE);
    process.exit(o.help ? 0 : 2);
  }
  try {
    process.exit((await hostedList(o)).status);
  } catch (e) {
    console.error(`could not check: ${e.message}`);
    process.exit(2);
  }
}
