// Copies the built web vault (apps/web/dist) into the iOS app (App/web). Run `npm run build -w @cap/web` first.
//
// WKWebView cannot answer https requests from inside the app, so the app shows its own page
// with loadSimulatedRequest (App/VaultViewController.swift): vault.html is index.html with
// app.js and app.css written into it, and compare.html likewise with app.css. Their
// Content-Security-Policy (csp.txt, also a <meta> in the page) allows exactly those inline
// blocks by hash and nothing else. app.json names every file with its SHA-256; the app checks
// them all each time it starts (Sources/CapBundle), so the code that handles the master
// password is the code that was installed, whatever the server sends later.
//
// The server is given here, once, as CAP_VAULT_ORIGIN (e.g. https://vault.example.com) and
// written into the app as origin.txt; the source names no server.
// --test: a server on this computer (http://localhost:<port>).
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const from = join(root, "..", "web", "dist");
const to = join(root, "App", "web");
if (!existsSync(join(from, "build.json"))) throw new Error("build the web vault first: npm run build -w @cap/web");
const testIdx = process.argv.indexOf("--test");
const raw = testIdx > 0 ? `http://localhost:${process.argv[testIdx + 1] || 8798}` : process.env.CAP_VAULT_ORIGIN || "";
let origin;
try {
  origin = new URL(raw).origin;
} catch {
  throw new Error("set CAP_VAULT_ORIGIN to your server, e.g. CAP_VAULT_ORIGIN=https://vault.example.com");
}
if (!/^https:\/\//.test(origin) && !/^http:\/\/localhost(:\d+)?$/.test(origin)) throw new Error(`CAP_VAULT_ORIGIN must be https (or http on localhost): ${origin}`);

const sha256hex = (b) => createHash("sha256").update(b).digest("hex");
const sha256b64 = (s) => createHash("sha256").update(s, "utf8").digest("base64");

// the web build's own check first
const built = JSON.parse(readFileSync(join(from, "build.json"), "utf8"));
for (const [name, hash] of Object.entries(built)) {
  if (sha256hex(readFileSync(join(from, name))) !== hash) throw new Error(`${name} does not match build.json`);
}
const js = readFileSync(join(from, "app.js"), "utf8");
const css = readFileSync(join(from, "app.css"), "utf8");
if (/<\/script/i.test(js) || /<\/style/i.test(css)) throw new Error("app.js or app.css cannot be written inside the page");

/** Replaces exactly one match of re in html, or stops. */
function once(html, re, by, what) {
  const n = (html.match(new RegExp(re.source, "g")) || []).length;
  if (n !== 1) throw new Error(`${what}: expected 1 match, found ${n}`);
  return html.replace(re, () => by);
}

// The policy the server sends (apps/server/src/index.ts CSP_WEB) with the inline blocks allowed
// by hash instead of 'self' for scripts and styles. The page has no other script or style.
const cspFor = (scriptHash, styleHash) =>
  [
    "default-src 'none'",
    `script-src ${scriptHash ? `'sha256-${scriptHash}' ` : ""}'wasm-unsafe-eval'`,
    `style-src 'sha256-${styleHash}'`,
    "img-src 'self' data:",
    "connect-src 'self' https://api.pwnedpasswords.com",
    "manifest-src 'self'",
    "frame-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
  ].join("; ");

function inline(name, withScript) {
  let html = readFileSync(join(from, name), "utf8");
  const styleHash = sha256b64(css);
  const scriptHash = withScript ? sha256b64(js) : "";
  const csp = cspFor(scriptHash, styleHash);
  html = once(html, /<link rel="stylesheet" href="\/app\.css"[^>]*>/, `<style>${css}</style>`, `${name} app.css`);
  if (withScript) html = once(html, /<script type="module" src="\/app\.js"[^>]*><\/script>/, `<script type="module">${js}</script>`, `${name} app.js`);
  // the service worker's manifest is not for the app
  html = html.replace(/<link rel="manifest"[^>]*>\n?/, "");
  // (the <meta> copy leaves out frame-ancestors, which works only as a header; the app sends the header too)
  const meta = csp.replace("frame-ancestors 'none'; ", "");
  html = once(html, /<meta charset="utf-8">/, `<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="${meta}">`, `${name} charset`);
  if (/<script[^>]*\bsrc=|<link rel="stylesheet"/i.test(html)) throw new Error(`${name} still loads code from outside`);
  return { html, csp };
}

const vault = inline("index.html", true);
const compare = inline("compare.html", false);

rmSync(to, { recursive: true, force: true });
// the app keeps only what it serves itself: no service worker, no web manifest
const keep = Object.keys(built).filter((n) => !["sw.js", "manifest.webmanifest", "index.html", "app.js", "app.css", "compare.html"].includes(n));
cpSync(from, to, { recursive: true, filter: (p) => p === from || keep.some((n) => p.endsWith(n)) });
writeFileSync(join(to, "vault.html"), vault.html);
writeFileSync(join(to, "compare.html"), compare.html);
writeFileSync(join(to, "csp.txt"), vault.csp + "\n");
writeFileSync(join(to, "csp-compare.txt"), compare.csp + "\n");
writeFileSync(join(to, "origin.txt"), origin + "\n");
const names = [...keep, "vault.html", "compare.html", "csp.txt", "csp-compare.txt"];
const manifest = Object.fromEntries(names.map((n) => [n, sha256hex(readFileSync(join(to, n)))]));
writeFileSync(join(to, "app.json"), JSON.stringify(manifest, null, 2) + "\n");

// the same check the app makes when it starts
const again = JSON.parse(readFileSync(join(to, "app.json"), "utf8"));
for (const [name, hash] of Object.entries(again)) {
  if (sha256hex(readFileSync(join(to, name))) !== hash) throw new Error(`${name} does not match app.json`);
}
console.log(`web vault copied into the iOS app: ${Object.keys(again).length} files, server ${origin}`);
