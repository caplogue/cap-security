#!/usr/bin/env node
// Cryptographic discovery (OWASP ASVS 5.0 V11.1.3): finds every place in the shipped source that
// touches a cryptographic primitive — WebCrypto (crypto.subtle), the CSPRNG, node:crypto, hash-wasm
// (Argon2id), @simplewebauthn, @noble/post-quantum (X-Wing), Android's javax.crypto / java.security and iOS's CryptoKit / Keychain,
// plus Math.random (allowed only for non-secret values) — and compares what it finds with the
// written inventory in docs/crypto-inventory.json.
//
// Exit 1 when the code uses cryptography the inventory does not list (undocumented), the
// inventory lists a use the code no longer has (stale), or an entry has no post-quantum status
// (pq: done | planned | not-needed | waiting, and its reason pq_why — docs/PQ_MIGRATION.md, ASVS V11.1.4). Both mean the inventory must be updated
// in the same change (docs/crypto-inventory.json, and the operator's crypto policy).
//
//   node scripts/crypto-inventory.mjs            # report + check
//   node scripts/crypto-inventory.mjs --list     # print every (file, kind) found, one per line
//   node scripts/crypto-inventory.mjs --json     # the findings as JSON (for an SBOM-style CBOM)
import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const INVENTORY = join(ROOT, "docs", "crypto-inventory.json");
const inv = JSON.parse(readFileSync(INVENTORY, "utf8"));

const HELPERS = new Set(inv.helpers ?? []);
const SELF = "scripts/crypto-inventory.mjs";
const SKIP_DIRS = new Set(["node_modules", "dist", "build", "out", ".build", "test", "tests", "Tests", "vendor", "www", "generated", ".gradle"]);
const EXT = /\.(ts|tsx|mts|js|mjs|cjs|java|kt|swift)$/;
const SKIP_FILE = /\.(test|spec|d)\.(ts|mts|js|mjs)$/;

/** @returns {Map<string, number>} kind -> count, for one file's text. */
export function discover(text, file) {
  const kinds = new Map();
  const add = (k) => kinds.set(k, (kinds.get(k) ?? 0) + 1);
  const each = (re, f) => { for (const m of text.matchAll(re)) f(m); };
  if (/\.(java|kt)$/.test(file)) {
    each(/\bimport\s+(javax\.crypto(?:\.[A-Za-z]+)+|java\.security\.(?:KeyStore|MessageDigest|SecureRandom|Signature|KeyPairGenerator|KeyFactory))\b/g, (m) => add(m[1]));
    return kinds;
  }
  if (/\.swift$/.test(file)) {
    each(/\bimport\s+(CryptoKit|CommonCrypto|Security)\b/g, (m) => add(`import ${m[1]}`));
    each(/\b(SecItem(?:Add|CopyMatching|Update|Delete)|SecRandomCopyBytes|SecKeyCreate[A-Za-z]*|SHA256|SHA384|SHA512|AES\.GCM|ChaChaPoly|HMAC<|P256\.|Curve25519\.)/g, (m) => add(m[1].replace(/<$/, "")));
    return kinds;
  }
  // crypto.subtle.x(...), subtle.x(...) and the subtle().x(...) accessor of packages/core.
  each(/\bsubtle(?:\s*\(\s*\))?\s*\.\s*([A-Za-z]+)\s*\(/g, (m) => add(`subtle.${m[1]}`));
  each(/\bgetRandomValues\s*\(/g, () => add("getRandomValues"));
  each(/\brandomUUID\s*\(/g, () => add("randomUUID"));
  each(/\bMath\.random\s*\(/g, () => add("Math.random"));
  each(/from\s+["']hash-wasm["']/g, () => add("hash-wasm"));
  each(/from\s+["'](@simplewebauthn\/[a-z-]+)["']/g, (m) => add(m[1]));
  each(/from\s+["'](@noble\/post-quantum\/[a-z.-]+)["']/g, (m) => add(m[1]));
  // node:crypto: one kind per imported name (randomBytes, createHash, sign, ...).
  each(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s+["'](?:node:)?crypto["']/g, (m) => {
    for (const raw of m[1].split(",")) {
      const name = raw.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0];
      if (name && !raw.trim().startsWith("type ")) add(`node:crypto.${name}`);
    }
  });
  // In-house wrappers (docs/crypto-inventory.json "helpers"): a file that imports one uses that primitive.
  each(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s+["']([^"']+)["']/g, (m) => {
    if (/^(node:)?crypto$/.test(m[2])) return;
    for (const raw of m[1].split(",")) {
      const t = raw.trim();
      const name = t.replace(/^type\s+/, "").split(/\s+as\s+/)[0];
      if (!t.startsWith("type ") && HELPERS.has(name)) add(`uses ${name}`);
    }
  });
  each(/import\s+\*\s+as\s+\w+\s+from\s+["'](?:node:)?crypto["']|require\(\s*["'](?:node:)?crypto["']\s*\)/g, () => add("node:crypto.*"));
  return kinds;
}

function walk(dir, out) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name) || name.startsWith(".")) continue;
    const p = join(dir, name);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, out);
    else if (EXT.test(name) && !SKIP_FILE.test(name)) out.push(p);
  }
  return out;
}

export function scan() {
  const files = [];
  for (const r of inv.roots) if (existsSync(join(ROOT, r))) walk(join(ROOT, r), files);
  // Code outside this repository that a shipped app imports (present only in the operator's monorepo).
  for (const e of inv.extra ?? []) if (existsSync(join(ROOT, e))) files.push(join(ROOT, e));
  const found = new Map(); // file -> Map(kind -> count)
  for (const f of files) {
    const rel = relative(ROOT, f).split("\\").join("/");
    if (rel === SELF) continue;
    const k = discover(readFileSync(f, "utf8"), rel);
    if (k.size) found.set(rel, k);
  }
  return found;
}

export const PQ = ["done", "planned", "not-needed", "waiting"];
/** Entries whose post-quantum status is missing or unknown, or whose reason is empty. */
export function pqProblems(entries) {
  const out = [];
  for (const e of entries) {
    if (!PQ.includes(e.pq)) out.push(`${e.file}  pq=${e.pq === undefined ? "(missing)" : JSON.stringify(e.pq)}`);
    else if (typeof e.pq_why !== "string" || e.pq_why.trim().length < 10) out.push(`${e.file}  pq_why (missing or too short)`);
  }
  return out;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const found = scan();
  const listed = new Map(inv.entries.map((e) => [e.file, new Set(e.kinds)]));
  const undocumented = [];
  const stale = [];
  for (const [file, kinds] of found) for (const k of kinds.keys()) if (!listed.get(file)?.has(k)) undocumented.push(`${file}  ${k}`);
  for (const e of inv.entries) {
    const present = existsSync(join(ROOT, e.file));
    if (!present && (inv.extra ?? []).includes(e.file)) continue; // outside this repository
    for (const k of e.kinds) if (!found.get(e.file)?.has(k)) stale.push(`${e.file}  ${k}`);
  }
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify([...found].map(([file, k]) => ({ file, kinds: Object.fromEntries(k), use: inv.entries.find((e) => e.file === file)?.use ?? null })), null, 2));
  } else if (process.argv.includes("--list")) {
    for (const [file, kinds] of found) for (const [k, n] of kinds) console.log(`${file}  ${k}  ${n}`);
  } else {
    let sites = 0;
    for (const k of found.values()) for (const n of k.values()) sites += n;
    console.log(`crypto inventory: ${found.size} files, ${sites} call sites found; ${inv.entries.length} files listed in docs/crypto-inventory.json`);
    console.log(`undocumented (in code, not in the inventory): ${undocumented.length}`);
    for (const u of undocumented) console.log(`  + ${u}`);
    console.log(`stale (in the inventory, not in code): ${stale.length}`);
    for (const s of stale) console.log(`  - ${s}`);
    const by = Object.fromEntries(PQ.map((k) => [k, inv.entries.filter((e) => e.pq === k).length]));
    console.log(`post-quantum (docs/PQ_MIGRATION.md): ${PQ.map((k) => `${k} ${by[k]}`).join(", ")}`);
  }
  const pq = pqProblems(inv.entries);
  if (pq.length) {
    console.log(`no post-quantum status (pq / pq_why): ${pq.length}`);
    for (const p of pq) console.log(`  ? ${p}`);
  }
  if (undocumented.length || stale.length || pq.length) process.exit(1);
}
