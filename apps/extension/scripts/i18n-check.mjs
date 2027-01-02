// Lists what each locale does not translate yet in the extension's screens.
//   node scripts/i18n-check.mjs            report
//   node scripts/i18n-check.mjs --strict   also exit 1 when something is missing (used by `npm test`)
//
// Same rules as apps/web/scripts/i18n-check.mjs. The catalog of a language is
// the web vault's (apps/web/src/i18n/locales) with the extension's own
// (src/locales) on top, exactly as src/i18n.ts merges them at run time.
// Text that never reaches a screen goes in src/locales/ignore.json.

import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ext = join(dirname(fileURLToPath(import.meta.url)), "..");
const webLoc = join(ext, "..", "web", "src", "i18n", "locales");
const extLoc = join(ext, "src", "locales");
const strict = process.argv.includes("--strict");
const asJson = process.argv.includes("--json");

/** Screens and the messages that reach them (errors thrown in the background are shown in the popup). inline.ts carries its own four languages (it draws inside web pages, outside i18n.ts). */
const SKIP = new Set(["manifest.ts", "config.ts", "protocol.ts", "i18n.ts", "ext.ts", "fields.ts", "site.ts", "device-keys.ts", "passkey-bridge.ts", "passkey-page.ts", "passkey-signal.ts", "offscreen.ts", "store-text.ts", "passkey-offer.ts", "inline.ts", "aiguard-page.ts"]);
const files = readdirSync(join(ext, "src")).filter((f) => f.endsWith(".ts") && !SKIP.has(f));

const plain = new Map();
const tpl = new Map();
for (const f of files) {
  const src = readFileSync(join(ext, "src", f), "utf8")
    .split("\n")
    .filter((l) => !/^\s*(\/\/|\*|\/\*\*|import)/.test(l))
    .join("\n");
  for (const m of src.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
    let v;
    try {
      v = JSON.parse(`"${m[1]}"`);
    } catch {
      continue;
    }
    if (/[a-z]{2,}/i.test(v) && (/ /.test(v) || /^[A-Z][a-z]/.test(v)) && !/^[a-z-]+\/|^\/|^#|^\w+:\/\/|^\[|^\.|[{}=<>]|;\S|^[^ ]*;/.test(v)) plain.set(v.trim(), f);
  }
  for (const m of src.matchAll(/`((?:[^`\\]|\\.)*)`/g)) {
    if (m[1].includes("`") || m[1].includes("\n")) continue;
    if (/[a-z]{3,} [a-z]{2,}/i.test(m[1].replace(/\$\{[^}]*\}/g, ""))) tpl.set(m[1], f);
  }
}
for (const f of readdirSync(join(ext, "src")).filter((f) => f.endsWith(".html"))) {
  // drop script/style/title blocks; repeat until nothing is left to drop (one pass can leave a block that two halves rebuild)
  let src = readFileSync(join(ext, "src", f), "utf8");
  for (let prev = ""; prev !== src; ) {
    prev = src;
    src = src.replace(/<(script|style|title)[^>]*>[\s\S]*?<\/\1>/g, "");
  }
  for (const m of src.matchAll(/>([^<]+)</g)) {
    const v = m[1].replace(/\s+/g, " ").trim();
    if (/[A-Za-z]{2,}/.test(v)) plain.set(v, f);
  }
  for (const m of src.matchAll(/(?:placeholder|aria-label|title)="([^"]+)"/g)) if (/[A-Za-z]{2,} /.test(m[1])) plain.set(m[1].trim(), f);
}

const ignore = JSON.parse(readFileSync(join(extLoc, "ignore.json"), "utf8"));
const ignored = (s) => ignore.exact.includes(s) || ignore.prefix.some((p) => s.startsWith(p));

const read = (dir, f) => {
  try {
    return JSON.parse(readFileSync(join(dir, f), "utf8"));
  } catch {
    return { strings: {}, patterns: [] };
  }
};
const samples = ["3", "Example", "example.com", "2027-01-31"];
let missingTotal = 0;
let broken = 0;
const out = {};
for (const f of readdirSync(extLoc).filter((f) => f.endsWith(".json") && f !== "ignore.json")) {
  const own = read(extLoc, f);
  const web = read(webLoc, f);
  const strings = new Map([...Object.entries(web.strings), ...Object.entries(own.strings)].map(([k, v]) => [k.trim(), v]));
  const pats = [];
  for (const [re, to] of [...own.patterns, ...web.patterns]) {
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
  for (const [s, from] of plain) if (!ignored(s) && !covers(s)) missing.push([from, s]);
  for (const [s, from] of tpl) {
    if (ignored(s)) continue;
    const ok = samples.some((v) => covers(s.replace(/\$\{[^}]*\}/g, v).trim()));
    if (!ok) missing.push([from, "`" + s + "`"]);
  }
  out[f] = missing;
  if (!asJson) {
    console.log(`${f}: ${missing.length} not translated`);
    for (const [from, s] of missing) console.log(`  ${from}\t${s}`);
  }
  missingTotal += missing.length;
}
if (asJson) process.stdout.write(JSON.stringify(out, null, 1));
if (broken || (strict && missingTotal)) process.exit(1);
