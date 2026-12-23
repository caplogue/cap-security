#!/usr/bin/env node
// Submit the built Firefox zip to AMO (addons.mozilla.org) through the v5 API — no browser login (#2694).
//
//   node apps/extension/scripts/amo-submit.mjs [--dry] [--notes <file>] [--expect <sha256 prefix>]
//
// Needs (in this order):
//   1. `CAP_DEFAULT_SERVER=https://vault.example.com CAP_ABOUT_URL=https://example.com/ npm run build -w @cap/extension`
//      from a LF working copy (cloud clone, or `git -c core.autocrlf=false clone`) so the zip is byte-identical to the
//      source build.
//   2. AMO API credentials in ~/.config/cap-security/amo-api.json: jwt_issuer / jwt_secret
//      (issued at https://addons.mozilla.org/developers/addon/api/key/).
// What it does: uploads dist/cap-security-firefox-<v>.zip (channel listed), waits for validation, then creates the
// version with the source zip (git archive of only what the extension build needs) and the reviewer notes.
// --dry: build the source zip and print what would be sent, without calling AMO.
import { createHmac, createHash, randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, mkdtempSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir, homedir } from "node:os";
import { fileURLToPath } from "node:url";

const ADDON = "cap-security";
const API = "https://addons.mozilla.org/api/v5";
const here = dirname(fileURLToPath(import.meta.url));
const ext = join(here, "..");
const repo = join(ext, "..", "..");
const args = process.argv.slice(2);
const dry = args.includes("--dry");
const notesArg = args.includes("--notes") ? args[args.indexOf("--notes") + 1] : "";
const version = JSON.parse(readFileSync(join(ext, "package.json"), "utf8")).version;
const zipPath = join(ext, "dist", `cap-security-firefox-${version}.zip`);
if (!existsSync(zipPath)) { console.error(`missing ${zipPath} — build first (see header)`); process.exit(1); }
const sha = (b) => createHash("sha256").update(b).digest("hex");
const xpi = readFileSync(zipPath);
// --expect <sha256 prefix>: stop unless the built zip is the one already reviewed/sent elsewhere (same version = same bytes)
const expect = args.includes("--expect") ? args[args.indexOf("--expect") + 1] : "";
if (expect && !sha(xpi).startsWith(expect)) { console.error(`built zip ${sha(xpi)} is not ${expect}… — build the commit of that version (LF) first`); process.exit(1); }

// Source for the reviewers: only what the extension build reads (same set as the 0.10.3 hand submission, SEC-003).
const SRC_PATHS = ["apps/extension", "packages/core", "apps/web/src/i18n/locales/ja.json", "apps/web/src/i18n/locales/fa.json", "apps/web/src/i18n/locales/ru.json",
  "apps/web/package.json", "apps/server/package.json", "package.json", "package-lock.json"];
const present = SRC_PATHS.filter((p) => existsSync(join(repo, p)));
const tmp = mkdtempSync(join(tmpdir(), "amo-"));
const srcZip = join(tmp, `cap-security-source-${version}.zip`);
execFileSync("git", ["-C", repo, "archive", "--format=zip", "-o", srcZip, "HEAD", "--", ...present]);
const src = readFileSync(srcZip);

const notes = notesArg ? readFileSync(notesArg, "utf8") : [
  `CAP SECURITY ${version}. Build: from the attached source, run \`npm ci --ignore-scripts\` then`,
  "`CAP_DEFAULT_SERVER=https://vault.example.com CAP_ABOUT_URL=https://example.com/ npm run build -w @cap/extension`",
  `(Node 22, LF line endings). dist/cap-security-firefox-${version}.zip is byte-identical to the upload (SHA-256 ${sha(xpi)}).`,
  "The source contains only what the extension build reads (apps/extension, packages/core, three translation files and the package manifests).",
  "Reviewer account: not needed for install; the extension talks only to the server the user configures (default https://vault.example.com).",
].join("\n");

console.log(`AMO ${ADDON} ${version}\n  xpi    ${zipPath} sha256 ${sha(xpi)}\n  source ${srcZip} (${present.length} paths) sha256 ${sha(src)}`);
if (dry) { console.log("--dry: not sent\n--- notes ---\n" + notes); process.exit(0); }

const tok = (f) => JSON.parse(readFileSync(join(homedir(), ".config", "cap-security", "amo-api.json"), "utf8"))[f];
const issuer = tok("jwt_issuer"), secret = tok("jwt_secret");
if (!issuer || !secret) { console.error("amo-api jwt_issuer / jwt_secret not in amo-api.json"); process.exit(1); }
const b64 = (o) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
function jwt() {
  const now = Math.floor(Date.now() / 1000);
  const h = b64({ alg: "HS256", typ: "JWT" }), p = b64({ iss: issuer, jti: randomUUID(), iat: now, exp: now + 60 });
  return `${h}.${p}.${createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url")}`;
}
async function amo(method, path, body) {
  const r = await fetch(API + path, { method, headers: { Authorization: `JWT ${jwt()}`, ...(body && !(body instanceof FormData) ? { "Content-Type": "application/json" } : {}) },
    body: body instanceof FormData ? body : body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${path} ${r.status}: ${t.slice(0, 500)}`);
  return t ? JSON.parse(t) : {};
}

const cur = await amo("GET", `/addons/addon/${ADDON}/`);
console.log(`  current_version ${cur.current_version?.version}`);
const fu = new FormData();
fu.append("upload", new Blob([xpi]), `cap-security-firefox-${version}.zip`);
fu.append("channel", "listed");
let up = await amo("POST", "/addons/upload/", fu);
for (let i = 0; i < 60 && !up.processed; i++) { await new Promise((r) => setTimeout(r, 5000)); up = await amo("GET", `/addons/upload/${up.uuid}/`); }
if (!up.valid) { console.error("validation failed:", JSON.stringify(up.validation?.messages || up, null, 1).slice(0, 2000)); process.exit(1); }
console.log(`  upload ${up.uuid} valid`);
const v = await amo("POST", `/addons/addon/${ADDON}/versions/`, { upload: up.uuid, approval_notes: notes });
console.log(`  version ${v.version} id ${v.id} status ${v.file?.status}`);
const fs = new FormData();
fs.append("source", new Blob([src]), `cap-security-source-${version}.zip`);
await amo("PATCH", `/addons/addon/${ADDON}/versions/${v.id}/`, fs);
console.log("  source attached — done");
