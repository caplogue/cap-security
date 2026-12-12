#!/usr/bin/env node
// ReDoS check (OWASP ASVS 5.0 V1.3.12): every regular expression in the TypeScript/JavaScript
// sources is checked with eslint-plugin-regexp for patterns that can backtrack exponentially or
// polynomially (e.g. (a+)+$, \s*\s*$), and for quadratic moves (e.g. /=+$/ on a long run of "="). Exits 1 on any finding, so `npm run typecheck` and CI fail.
//
// TypeScript 7 has no JavaScript API for typescript-eslint, so each file is first turned into
// JavaScript with esbuild (types removed, regex literals and new RegExp("…") kept as written), linted
// with ESLint's own parser, and the positions are mapped back through esbuild's source map.
//
// Usage: node scripts/lint-regex.mjs [file or dir …]   (default: apps/*/src, apps/*/*.ts, packages/*/src)
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { transform } from "esbuild";
import { Linter } from "eslint";
import regexp from "eslint-plugin-regexp";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const EXT = /\.(?:[cm]?ts|tsx|[cm]?js|jsx)$/;
const SKIP = new Set(["node_modules", "dist", "build", ".wrangler", "out", "coverage"]);

function walk(p, out) {
  if (!existsSync(p)) return;
  const s = statSync(p);
  if (s.isFile()) {
    if (EXT.test(p) && !p.endsWith(".d.ts")) out.push(p);
    return;
  }
  for (const name of readdirSync(p)) if (!SKIP.has(name)) walk(join(p, name), out);
}

function defaultTargets() {
  const t = [];
  for (const top of ["apps", "packages"]) {
    const dir = join(root, top);
    if (!existsSync(dir)) continue;
    for (const pkg of readdirSync(dir)) {
      const base = join(dir, pkg);
      if (!statSync(base).isDirectory()) continue;
      t.push(join(base, "src"));
      for (const f of readdirSync(base)) if (EXT.test(f) && !f.endsWith(".d.ts") && !f.endsWith(".config.ts")) t.push(join(base, f));
    }
  }
  return t;
}

// ----- source map (VLQ) → original line/column -----
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function decodeMappings(mappings) {
  const lines = [];
  let srcLine = 0, srcCol = 0, src = 0, name = 0;
  for (const line of mappings.split(";")) {
    const segs = [];
    let genCol = 0;
    for (const seg of line.split(",")) {
      if (!seg) continue;
      const v = [];
      let shift = 0, acc = 0;
      for (const ch of seg) {
        const d = B64.indexOf(ch);
        acc += (d & 31) << shift;
        if (d & 32) shift += 5;
        else {
          v.push(acc & 1 ? -(acc >>> 1) : acc >>> 1);
          acc = 0;
          shift = 0;
        }
      }
      genCol += v[0];
      if (v.length >= 4) {
        src += v[1];
        srcLine += v[2];
        srcCol += v[3];
        if (v.length >= 5) name += v[4];
        segs.push([genCol, srcLine, srcCol]);
      }
    }
    lines.push(segs);
  }
  return lines;
}
function original(map, line, col) {
  // line is 1-based, col 1-based (ESLint); returns 1-based line/col in the source
  for (let l = line - 1; l >= 0; l--) {
    const segs = map[l] ?? [];
    let best = null;
    for (const s of segs) if (l < line - 1 || s[0] <= col - 1) best = s;
    if (best) return { line: best[1] + 1, column: best[2] + 1 };
  }
  return { line, column: col };
}

const config = [
  {
    plugins: { regexp },
    languageOptions: { ecmaVersion: "latest", sourceType: "module" },
    rules: {
      "regexp/no-super-linear-backtracking": ["error", { report: "certain" }],
      // Quadratic (not exponential) scans such as /\/+$/ trims: a gate since #1640 (use trimTrailing from
      // @cap/core/encoding or a one-pass loop instead). --move is still accepted and changes nothing.
      "regexp/no-super-linear-move": ["error", { report: "certain", ignoreSticky: true, ignorePartial: true }],
    },
  },
];

const args = process.argv.slice(2).filter((a) => a !== "--move");
const files = [];
for (const t of args.length ? args.map((a) => resolve(a)) : defaultTargets()) walk(t, files);

const linter = new Linter({ configType: "flat" });
let problems = 0;
for (const file of files) {
  const code = readFileSync(file, "utf8");
  const loader = /x$/.test(file) ? (file.endsWith(".tsx") ? "tsx" : "jsx") : /ts$/.test(file) ? "ts" : "js";
  let out;
  try {
    out = await transform(code, { loader, format: "esm", target: "esnext", sourcemap: "external", sourcefile: file, jsx: "preserve" });
  } catch (e) {
    console.error(`${relative(root, file)}: esbuild could not read it: ${e.message}`);
    problems++;
    continue;
  }
  const map = decodeMappings(JSON.parse(out.map).mappings);
  const msgs = linter.verify(out.code, config, { filename: file.replace(EXT, ".mjs") });
  for (const m of msgs) {
    const at = m.line ? original(map, m.line, m.column) : { line: 0, column: 0 };
    console.error(`${relative(root, file)}:${at.line}:${at.column}  ${m.ruleId ?? "parse"}  ${m.message}`);
    problems++;
  }
}
if (problems) {
  console.error(`\nlint:regex: ${problems} problem(s) in ${files.length} files`);
  process.exit(1);
}
console.log(`lint:regex: ${files.length} files, no super-linear regular expressions`);
