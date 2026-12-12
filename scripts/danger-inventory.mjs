#!/usr/bin/env node
// Dangerous functionality and risky components (OWASP ASVS 5.0 V15.1.4, V15.1.5, V15.2.5).
//
// docs/DANGEROUS.md lists them and the guard around each; docs/danger-inventory.json is the same list
// in a form this script checks. Exit 1 when
//   - shipped source uses a dangerous API (child process, JS bridge, MAIN-world script, eval, a local
//     listener, script evaluated in a web view …) in a file the inventory does not list (undocumented), or
//   - a guard no longer holds: a "must" pattern is missing or a "mustNot" pattern is present, or
//   - a listed file or package is gone (stale).
// A new dangerous use therefore needs its row (and its guard) in the same change.
//
//   node scripts/danger-inventory.mjs           # report + check
//   node scripts/danger-inventory.mjs --list    # every (file, api) found
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const inv = JSON.parse(readFileSync(join(ROOT, "docs", "danger-inventory.json"), "utf8"));
const SKIP_DIRS = new Set(["node_modules", "dist", "build", "out", ".build", "test", "tests", "Tests", "vendor", "www", "generated", ".gradle", "scripts"]);
const EXT = /\.(ts|tsx|mts|js|mjs|cjs|java|kt|swift)$/;
const SKIP_FILE = /\.(test|spec|d)\.(ts|mts|js|mjs)$/;

/** Dangerous APIs: name → pattern (comments are not stripped: a mention in a comment also needs its row). */
export const APIS = {
  "child process": /\bnode:child_process\b|\bfrom "child_process"/,
  "eval / Function": /\beval\(|\bnew Function\(/,
  "Android JS bridge": /\baddJavascriptInterface\b|\bWebMessageListener\b/,
  "iOS script handler": /\bWKScriptMessageHandler/,
  "script into a page": /\bexecuteJavaScript\(|\bevaluateJavaScript\(|world: "MAIN"|"MAIN" \|/,
  "local listener": /\bcreateServer\(|\.listen\(0,|\.listen\(\s*path\b|\bnet\.createServer\b/,
  "raw HTML": /\bdangerouslySetInnerHTML\b|\.outerHTML\s*=|document\.write\(/,
};

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) { if (!SKIP_DIRS.has(name) && !name.startsWith(".")) yield* walk(p); }
    else if (EXT.test(name) && !SKIP_FILE.test(name)) yield p;
  }
}

const found = new Map(); // file -> [api]
for (const top of ["apps", "packages"]) {
  for (const p of walk(join(ROOT, top))) {
    const text = readFileSync(p, "utf8");
    const hits = Object.entries(APIS).filter(([, re]) => re.test(text)).map(([k]) => k);
    if (hits.length) found.set(relative(ROOT, p).split("\\").join("/"), hits);
  }
}

if (process.argv.includes("--list")) {
  for (const [f, hits] of found) console.log(`${f}\t${hits.join(", ")}`);
  process.exit(0);
}

const errors = [];
const listed = new Set(inv.functions.flatMap((d) => d.files));
for (const [f, hits] of found) if (!listed.has(f)) errors.push(`undocumented: ${f} uses ${hits.join(", ")} — add it to docs/danger-inventory.json and docs/DANGEROUS.md with its guard`);
for (const f of listed) if (!existsSync(join(ROOT, f))) errors.push(`stale: ${f} is listed but gone`);

let checked = 0;
for (const row of [...inv.components, ...inv.functions]) {
  if (row.package && !existsSync(join(ROOT, row.package))) errors.push(`stale: ${row.id} ${row.package} is gone`);
  if (!row.guards?.length) errors.push(`${row.id} has no guard`);
  for (const g of row.guards ?? []) {
    const path = join(ROOT, g.file);
    if (!existsSync(path)) { errors.push(`${row.id}: ${g.file} is gone (${g.why})`); continue; }
    const text = readFileSync(path, "utf8");
    if (g.must && !new RegExp(g.must).test(text)) errors.push(`${row.id}: guard lost in ${g.file}: ${g.why} (expected /${g.must}/)`);
    if (g.mustNot && new RegExp(g.mustNot).test(text)) errors.push(`${row.id}: guard broken in ${g.file}: ${g.why} (found /${g.mustNot}/)`);
    checked++;
  }
}

if (errors.length) {
  for (const e of errors) console.error(`danger-inventory: ${e}`);
  process.exit(1);
}
console.log(`danger-inventory: ${inv.components.length} risky components, ${inv.functions.length} dangerous functions, ${found.size} files with dangerous APIs all listed, ${checked} guards hold`);
