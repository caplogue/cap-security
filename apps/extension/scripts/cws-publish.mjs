// Uploads a new version of the extension to the Chrome Web Store and sends it to review (API v2),
// only after the zip built here is the one a signed release lists.
//
//   node apps/extension/scripts/cws-publish.mjs --tag vX.Y.Z [--release <dir>] [--trusted-root <file>] [--dry] [--no-build] [--trial]
//
// Build with the store's values: CAP_DEFAULT_SERVER and CAP_ABOUT_URL (scripts/build.mjs), the same ones the release
// workflow takes from the repository variables. A zip still pointing at the placeholder vault is never uploaded.
//
// 1. builds the extension (scripts/build.mjs, deterministic) unless --no-build, and checks that the SHA-256 of
//    dist/cap-security-chrome-<v>.zip is the one in the release's build-extension.json, after checking that file's
//    Sigstore signature the way release-hashes.mjs does (certificate chain, release workflow of the repository,
//    tag, transparency log). Any difference stops here.
//    The release files come from <dir> when --release is given, otherwise from
//    https://github.com/<repo>/releases/download/<tag>/. Sigstore's trusted_root.json: --trusted-root, or <dir>.
// 2. asks the store (fetchStatus) for the published version and stops unless the manifest's version is higher
//    (and stops if a review is already pending).
// 3. uploads the zip and waits until the store has processed it.
// 4. publishes it (= sends it to review; the store publishes it on approval).
// 5. prints the result and starts the review watch (pm.py review add) when that script is next to this repository.
// --dry stops after 2.
// --trial (only with --dry) checks a trial run of release.yml (workflow_dispatch): its signature names the branch
// (release.yml@refs/heads/main), not a tag, so the identity is matched against the main branch instead.
//
// The key is a service account's JSON (scope chromewebstore) read from CWS_KEY_FILE or
// ~/.config/cap-security/cws-sa.json. It is never written anywhere by this script and must not be
// added to the repository.
import { createHash, createSign } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { verifyBuildSignature } from "../../desktop/src/sigstore.mjs";

export const PUBLISHER = "f8679aaf-c8fb-443f-8979-eec3daa29a16";
export const ITEM = "mgipikagniedamdegmgdjlkiiffoikae";
const API = "https://chromewebstore.googleapis.com";
const SCOPE = "https://www.googleapis.com/auth/chromewebstore";
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

/** -1 / 0 / 1 for dotted numeric versions ("0.10.0" > "0.9.3"). */
export function compareVersions(a, b) {
  const x = String(a).split(".").map(Number), y = String(b).split(".").map(Number);
  if ([...x, ...y].some((n) => !Number.isInteger(n) || n < 0)) throw new Error(`not a version: ${a} / ${b}`);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** Step 1 on bytes: the signed list must name the zip with exactly this SHA-256. Throws otherwise. */
export function checkSignedZip({ zip, zipName, list, bundle, trustedRoot, repo, tag, trial = false, verify = verifyBuildSignature }) {
  const r = verify(list, bundle, trustedRoot, repo);
  const ref = trial ? "@refs/heads/main" : `@refs/tags/${tag}`;
  if (!r.identity.endsWith(ref)) throw new Error(`build-extension.json was signed for ${r.identity}, not ${trial ? "a trial run on main" : tag}`);
  const want = JSON.parse(Buffer.from(list).toString("utf8"))[zipName];
  if (!want) throw new Error(`${zipName} is not in the signed build-extension.json of ${tag}`);
  const got = createHash("sha256").update(zip).digest("hex");
  if (got !== want) throw new Error(`${zipName}: built ${got}, signed ${want} — the source here is not the release`);
  return { identity: r.identity, sha256: got };
}

/**
 * True when the built options page still prefills the open source's placeholder vault (not a store build).
 * Only the default itself counts: the address as a whole string literal in options.js (DEFAULT_SERVER) or as the
 * input's placeholder in options.html. The same address inside a sentence ("for example https://vault.example.com",
 * instance-check.ts and its translations) is in every build, the store's included.
 */
export function placeholderBuild(optionsJs, optionsHtml = "") {
  return /(["'`])https:\/\/vault\.example\.com\1/.test(optionsJs) || optionsHtml.includes('placeholder="https://vault.example.com"');
}

/** Step 2 on the store's answer: the versions published / in review, and whether `version` may go up. */
export function checkStoreVersion(status, version) {
  const ver = (s) => (s?.distributionChannels ?? []).map((c) => c.crxVersion).filter(Boolean);
  const published = ver(status?.publishedItemRevisionStatus);
  const sub = status?.submittedItemRevisionStatus;
  const top = published.reduce((m, v) => (compareVersions(v, m) > 0 ? v : m), "0");
  if (status?.takenDown) throw new Error("the item is taken down in the store");
  if (sub?.state === "PENDING_REVIEW") throw new Error(`a version is already in review (${ver(sub).join(", ") || "?"})`);
  if (compareVersions(version, top) <= 0) throw new Error(`manifest ${version} is not higher than the published ${top}`);
  return { published: top, submitted: sub ? `${sub.state} ${ver(sub).join(", ")}` : null };
}

function args(argv) {
  const o = { repo: "caplogue/cap-security", dry: false, build: true, trial: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry") o.dry = true;
    else if (a === "--no-build") o.build = false;
    else if (a === "--trial") o.trial = true;
    else if (["--tag", "--release", "--trusted-root", "--repo"].includes(a)) o[a.slice(2).replace("-r", "R")] = argv[++i];
    else throw new Error(`unknown argument: ${a}`);
  }
  if (!/^v\d+\.\d+\.\d+/.test(o.tag ?? "")) throw new Error("usage: cws-publish.mjs --tag vX.Y.Z [--release <dir>] [--trusted-root <file>] [--dry] [--no-build] [--trial]");
  if (o.trial && !o.dry) throw new Error("--trial only checks (add --dry): a trial run is never uploaded");
  return o;
}

async function releaseFile(o, name) {
  if (o.release) return readFileSync(join(o.release, name));
  const url = `https://github.com/${o.repo}/releases/download/${o.tag}/${name}`;
  const r = await fetch(url, { redirect: "follow" });
  if (!r.ok) throw new Error(`${url} answered ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

async function token() {
  const file = process.env.CWS_KEY_FILE;
  if (file && !existsSync(file)) throw new Error(`no service account key at ${file}`);
  const k = file ? JSON.parse(readFileSync(file, "utf8")) : JSON.parse(readFileSync(join(homedir(), ".config", "cap-security", "cws-sa.json"), "utf8"));
  const b64 = (v) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: "RS256", typ: "JWT" })}.${b64({ iss: k.client_email, scope: SCOPE, aud: k.token_uri || "https://oauth2.googleapis.com/token", iat: now, exp: now + 600 })}`;
  const sig = createSign("RSA-SHA256").update(body).sign(k.private_key).toString("base64url");
  const r = await fetch(k.token_uri || "https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${body}.${sig}` }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error(`token: ${r.status} ${j.error ?? ""} ${j.error_description ?? ""}`);
  return j.access_token;
}

async function store(at, method, path, body, type) {
  const r = await fetch(`${API}${path}`, { method, headers: { authorization: `Bearer ${at}`, ...(type ? { "content-type": type } : {}) }, body });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${j.error?.message ?? ""}`);
  return j;
}

async function main() {
  const o = args(process.argv.slice(2));
  const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  if (o.build) {
    const b = spawnSync(process.execPath, [join(here, "build.mjs")], { stdio: "inherit" });
    if (b.status !== 0) throw new Error("build failed");
  }
  const zipName = `cap-security-chrome-${version}.zip`;
  const zip = readFileSync(join(root, "dist", zipName));
  const trustedRoot = JSON.parse(readFileSync(o.trustedRoot || join(o.release ?? ".", "trusted_root.json"), "utf8"));
  const list = await releaseFile(o, "build-extension.json");
  const bundle = JSON.parse((await releaseFile(o, "build-extension.json.sigstore.json")).toString("utf8"));
  const s = checkSignedZip({ zip, zipName, list, bundle, trustedRoot, repo: o.repo, tag: o.tag, trial: o.trial });
  console.log(`1 ✓ ${zipName} ${s.sha256} = signed by ${s.identity}`);

  const at = await token();
  const name = `/v2/publishers/${PUBLISHER}/items/${ITEM}`;
  const v = checkStoreVersion(await store(at, "GET", `${name}:fetchStatus`), version);
  console.log(`2 ✓ store published ${v.published}${v.submitted ? ` (last submitted: ${v.submitted})` : ""} < ${version}`);
  if (o.dry) return console.log("--dry: stopped before uploading");
  if (placeholderBuild(readFileSync(join(root, "dist", "chrome", "options.js"), "utf8"), readFileSync(join(root, "dist", "chrome", "options.html"), "utf8"))) {
    throw new Error("this build points at the placeholder vault: build with CAP_DEFAULT_SERVER / CAP_ABOUT_URL set to the store's values");
  }

  let up = await store(at, "POST", `/upload${name}:upload`, zip, "application/zip");
  for (let i = 0; up.uploadState === "IN_PROGRESS" && i < 60; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    up = { uploadState: (await store(at, "GET", `${name}:fetchStatus`)).lastAsyncUploadState, crxVersion: up.crxVersion };
  }
  if (up.uploadState !== "SUCCEEDED") throw new Error(`upload: ${up.uploadState}`);
  console.log(`3 ✓ uploaded ${up.crxVersion ?? version}`);

  const p = await store(at, "POST", `${name}:publish`, JSON.stringify({ publishType: "DEFAULT_PUBLISH", blockOnWarnings: true }), "application/json");
  console.log(`4 ✓ sent to review: ${p.state}${p.warningInfo ? ` warnings ${JSON.stringify(p.warningInfo)}` : ""}`);

  console.log("5 watch the store's review mail");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main().catch((e) => {
    console.error(`stopped: ${e.message}`);
    process.exit(1);
  });
}
