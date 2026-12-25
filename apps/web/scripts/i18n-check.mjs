// Lists what each locale does not translate yet.
//   node scripts/i18n-check.mjs            report
//   node scripts/i18n-check.mjs --strict   also exit 1 when something is missing (used by `npm run e2e`)
//
// The English text is read from the source: every quoted string and template
// that looks like screen text (src/ui, src/main.ts, src/webauthn.ts and the
// labels and error reasons of packages/core). A template is tried with each
// ${…} replaced by a sample value, so it is covered when one of the locale's
// patterns matches it. Text that is not shown on screen (selectors, CSS, data
// written into items) goes in src/i18n/ignore.json.

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const repo = join(web, "..", "..");
const strict = process.argv.includes("--strict");

const files = [
  ...readdirSync(join(web, "src/ui")).filter((f) => f.endsWith(".ts")).map((f) => join(web, "src/ui", f)),
  ...readdirSync(join(web, "src/cloud")).filter((f) => f.endsWith(".ts")).map((f) => join(web, "src/cloud", f)),
  join(web, "src/main.ts"),
  join(web, "src/webauthn.ts"),
  join(repo, "packages/core/src/kinds.ts"),
  join(repo, "packages/core/src/importers.ts"),
  join(repo, "packages/core/src/cxf.ts"),
  join(repo, "packages/core/src/audit.ts"),
  // #3375: the reasons these throw are shown after "Two-step code:", "Private key:", "Variables (.env):" (B-6)
  join(repo, "packages/core/src/totp.ts"),
  join(repo, "packages/core/src/ssh.ts"),
  join(repo, "packages/core/src/envvars.ts"),
];

const plain = new Map();
const tpl = new Map();
for (const f of files) {
  const src = readFileSync(f, "utf8")
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*\*|import)/.test(l))
    .join("\n");
  const name = f.split(/[\\/]/).pop();
  for (const m of src.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
    let v;
    try {
      v = JSON.parse(`"${m[1]}"`);
    } catch {
      continue; // a JS-only escape (\0, \x…): not screen text
    }
    if (/[a-z]{2,}/i.test(v) && (/ /.test(v) || /^[A-Z][a-z]/.test(v)) && !/^[a-z-]+\/|^\/|^#|^\w+:\/\/|^\[|^\.|[{}=<>]|;\S|^[^ ]*;/.test(v)) plain.set(v.trim(), name);
  }
  for (const m of src.matchAll(/`((?:[^`\\]|\\.)*)`/g)) {
    if (m[1].includes("`") || m[1].includes("\n")) continue;
    if (/[a-z]{3,} [a-z]{2,}/i.test(m[1].replace(/\$\{[^}]*\}/g, ""))) tpl.set(m[1], name);
  }
}

const ignore = JSON.parse(readFileSync(join(web, "src/i18n/ignore.json"), "utf8"));
const ignored = (s) => ignore.exact.includes(s) || ignore.prefix.some((p) => s.startsWith(p));

const samples = ["3", "Example", "example.com", "2027-01-31"];
let missingTotal = 0;
let broken = 0;
for (const f of readdirSync(join(web, "src/i18n/locales")).filter((f) => f.endsWith(".json"))) {
  const loc = JSON.parse(readFileSync(join(web, "src/i18n/locales", f), "utf8"));
  // the hosted edition's own text (src/cloud/locales.json, merged at run time by src/cloud/strings.ts)
  const cloudFile = join(web, "src/cloud/locales.json");
  const cloud = existsSync(cloudFile) ? JSON.parse(readFileSync(cloudFile, "utf8"))[f.replace(/\.json$/, "")] ?? {} : {};
  const strings = new Map(Object.entries({ ...loc.strings, ...cloud }).map(([k, v]) => [k.trim(), v]));
  const pats = [];
  for (const [re, to] of loc.patterns) {
    try {
      pats.push(new RegExp(re));
    } catch (e) {
      console.log(`${f}: broken pattern ${re}: ${e.message}`);
      broken++;
    }
    if (/\$[tl]?0/.test(to)) console.log(`${f}: ${re} uses $0`);
  }
  const covers = (s) => strings.has(s) || pats.some((p) => p.test(s)) || (s.includes(" · ") && s.split(" · ").every((p) => !/[A-Za-z]{3,}/.test(p) || covers(p.trim())));
  const missing = [];
  for (const [s, from] of plain) if (!ignored(s) && !covers(s)) missing.push(`${from}\t${s}`);
  for (const [s, from] of tpl) {
    if (ignored(s)) continue;
    const ok = samples.some((v) => covers(s.replace(/\$\{[^}]*\}/g, v).trim().replace(/^· /, "")));
    if (!ok) missing.push(`${from}\t\`${s}\``);
  }
  console.log(`${f} (${loc.name}): ${strings.size} strings, ${pats.length} patterns, ${missing.length} not translated`);
  for (const m of missing) console.log(`  ${m}`);
  missingTotal += missing.length;
}
if (broken || (strict && missingTotal)) process.exit(1);
