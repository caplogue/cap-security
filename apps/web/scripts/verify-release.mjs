// Compares a running web vault with a signed release (監査 T-13).
//
//   node apps/web/scripts/verify-release.mjs --release <build.json: file, URL or vX.Y.Z> --site <https://instance>
//                                            [--repo owner/name] [--hosted] [--no-files]
//
// --release  the build.json to trust: a local file, an https URL, or a tag
//            (downloaded from https://github.com/<repo>/releases/download/<tag>/).
//            Check its signature first with cosign verify-blob (README).
// --hosted   with a tag: take build-hosted.json (what the hosted instance served
//            when the release was made) instead of the open build.json.
// --site     the instance to check. Its /build.json must list exactly the same
//            files and hashes, and (unless --no-files) every file it serves is
//            downloaded and hashed, so an instance cannot hide a changed script
//            behind an honest-looking build.json.
//
// Exit code: 0 everything matches, 1 something differs, 2 could not check
// (bad arguments, a download failed).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const USAGE = "usage: verify-release.mjs --release <file|https URL|vX.Y.Z> --site <https://instance> [--repo owner/name] [--hosted] [--no-files]";

function args(argv) {
  const o = { repo: "caplogue/cap-security", hosted: false, files: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--hosted") o.hosted = true;
    else if (a === "--no-files") o.files = false;
    else if (a === "--release" || a === "--site" || a === "--repo") o[a.slice(2)] = argv[++i];
    else if (a === "--help" || a === "-h") o.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  return o;
}

const isHash = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);

function parseBuild(text, where) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    throw new Error(`${where} is not JSON`);
  }
  if (!j || typeof j !== "object" || Array.isArray(j)) throw new Error(`${where} is not a build.json`);
  for (const [k, v] of Object.entries(j)) {
    if (!isHash(v) || !/^[A-Za-z0-9._-]+$/.test(k)) throw new Error(`${where}: "${k}" is not a file name with a SHA-256`);
  }
  return j;
}

async function fetchBytes(url) {
  const r = await fetch(url, { redirect: "follow", headers: { "cache-control": "no-cache" } });
  if (!r.ok) throw new Error(`${url} answered ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
}

/** Where a build.json key is served: index.html is "/", the stand-alone pages drop ".html" too. */
function servedPath(name) {
  if (name === "index.html") return "/";
  return `/${name}`;
}

async function loadRelease(o) {
  const r = o.release;
  if (/^v\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$/.test(r)) {
    if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(o.repo)) throw new Error(`bad --repo ${o.repo}`);
    const url = `https://github.com/${o.repo}/releases/download/${r}/${o.hosted ? "build-hosted.json" : "build.json"}`;
    return { where: url, text: new TextDecoder().decode(await fetchBytes(url)) };
  }
  if (/^https:\/\//.test(r)) return { where: r, text: new TextDecoder().decode(await fetchBytes(r)) };
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(r)) return { where: r, text: new TextDecoder().decode(await fetchBytes(r)) };
  return { where: r, text: readFileSync(r, "utf8") };
}

export async function verify(o, log = console.log) {
  const rel = await loadRelease(o);
  const want = parseBuild(rel.text, rel.where);
  const site = o.site.replace(/\/+$/, "");
  const got = parseBuild(new TextDecoder().decode(await fetchBytes(`${site}/build.json`)), `${site}/build.json`);
  const problems = [];
  for (const [k, v] of Object.entries(want)) {
    if (!(k in got)) problems.push(`${k}: in the release, not listed by the instance`);
    else if (got[k] !== v) problems.push(`${k}: the instance lists ${got[k].slice(0, 16)}…, the release ${v.slice(0, 16)}…`);
  }
  for (const k of Object.keys(got)) if (!(k in want)) problems.push(`${k}: listed by the instance, not in the release`);
  if (o.files) {
    for (const [k, v] of Object.entries(want)) {
      if (!(k in got)) continue;
      let h;
      try {
        h = createHash("sha256").update(await fetchBytes(`${site}${servedPath(k)}`)).digest("hex");
      } catch (e) {
        problems.push(`${k}: could not be downloaded (${e.message})`);
        continue;
      }
      if (h !== v) problems.push(`${k}: the file the instance serves hashes to ${h.slice(0, 16)}…, the release says ${v.slice(0, 16)}…`);
    }
  }
  log(`release:  ${rel.where} (${Object.keys(want).length} files)`);
  log(`instance: ${site}`);
  if (problems.length) {
    for (const p of problems) log(`DIFFERS  ${p}`);
    log(`\n${problems.length} difference(s): the instance does not serve this release.`);
    return 1;
  }
  log(`\nOK: the instance serves exactly this release${o.files ? " (every file downloaded and hashed)" : ""}.`);
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("verify-release.mjs")) {
  let o;
  try {
    o = args(process.argv.slice(2));
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    process.exit(2);
  }
  if (o.help || !o.release || !o.site || !/^https?:\/\//.test(o.site)) {
    console.error(USAGE);
    process.exit(o.help ? 0 : 2);
  }
  try {
    process.exit(await verify(o));
  } catch (e) {
    console.error(`could not check: ${e.message}`);
    process.exit(2);
  }
}
