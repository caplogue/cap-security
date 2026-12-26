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
// The server's CA keys are given as CAP_VAULT_PINS (scripts/vault-pins.mjs) and written into
// Generated/App-Info.plist, Generated/AutoFill-Info.plist and Generated/MacAutoFill-Info.plist (App/, AutoFill/ and MacAutoFill/ Info.plist
// with NSPinnedDomains), which project.yml uses for the app and the AutoFill extension (MASVS-NETWORK-2).
// The Turnstile check's own origin (the server's TURNSTILE_ORIGIN) is given as CAP_TURNSTILE_ORIGIN and
// written as turnstile.txt (in app.json): the pages' frame-src names it and nothing else, and the app lets
// no other frame load (MASVS-PLATFORM-2: the server's pages never run in the vault's origin in the app).
// World ID on the server (#2473) is given as CAP_WORLDID=1: the pages' connect-src then names World's
// bridge (where IDKit talks to from the vault's page; apps/server/src/cspweb.ts WORLDID_BRIDGE), and not otherwise.
// --test: a server on this computer (http://localhost:<port>).
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { iosInfoPlist, vaultPins } from "../../../scripts/vault-pins.mjs";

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

const tsRaw = testIdx > 0 ? "" : process.env.CAP_TURNSTILE_ORIGIN || "";
const turnstile = tsRaw ? new URL(tsRaw).origin : "";
if (turnstile && (turnstile !== tsRaw.replace(/\/$/, "") || !turnstile.startsWith("https://") || turnstile === origin)) {
  throw new Error(`CAP_TURNSTILE_ORIGIN must be https://<host> apart from the vault: ${tsRaw}`);
}

const WORLDID_BRIDGE = "https://bridge.worldcoin.org";
const widRaw = testIdx > 0 ? "" : process.env.CAP_WORLDID || "";
if (widRaw && widRaw !== "1" && widRaw !== "none") throw new Error(`CAP_WORLDID must be 1 or none: ${widRaw}`);
const worldId = widRaw === "1";

const pins = vaultPins(origin);
const gen = join(root, "Generated");
rmSync(gen, { recursive: true, force: true });
mkdirSync(gen, { recursive: true });
writeFileSync(join(gen, "App-Info.plist"), iosInfoPlist(readFileSync(join(root, "App", "Info.plist"), "utf8"), pins));
writeFileSync(join(gen, "AutoFill-Info.plist"), iosInfoPlist(readFileSync(join(root, "AutoFill", "Info.plist"), "utf8"), pins));
// #1673: the Mac's credential provider extension (project.yml CAPSecurityMacAutoFill), the same server keys
writeFileSync(join(gen, "MacAutoFill-Info.plist"), iosInfoPlist(readFileSync(join(root, "MacAutoFill", "Info.plist"), "utf8"), pins));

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

// The policy the server sends (apps/server/src/cspweb.ts cspWeb) with the inline blocks allowed
// by hash instead of 'self' for scripts and styles. The page has no other script or style.
const cspFor = (scriptHash, styleHash) =>
  [
    "default-src 'none'",
    `script-src ${scriptHash ? `'sha256-${scriptHash}' ` : ""}'wasm-unsafe-eval'`,
    `style-src 'sha256-${styleHash}'`,
    "img-src 'self' data:",
    `connect-src 'self' https://api.pwnedpasswords.com${worldId ? ` ${WORLDID_BRIDGE}` : ""}`,
    "manifest-src 'self'",
    // the Turnstile check on its own origin only; never the vault's own origin (MASVS-PLATFORM-2)
    `frame-src ${turnstile || "'none'"}`,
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
  // (#4344: index.html's links carry ?v=<version>)
  html = once(html, /<link rel="stylesheet" href="\/app\.css(?:\?v=[0-9a-f]+)?"[^>]*>/, `<style>${css}</style>`, `${name} app.css`);
  if (withScript) html = once(html, /<script type="module" src="\/app\.js(?:\?v=[0-9a-f]+)?"[^>]*><\/script>/, `<script type="module">${js}</script>`, `${name} app.js`);
  // #4344: the early /api/health is for the served page; inside the app the vault asks the server itself
  html = html.replace(/<!-- #4344: \/api\/health[^\n]*\n<link rel="preload" href="\/api\/health"[^>]*>\n?/, "");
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
if (turnstile) writeFileSync(join(to, "turnstile.txt"), turnstile + "\n");
const names = [...keep, "vault.html", "compare.html", "csp.txt", "csp-compare.txt", ...(turnstile ? ["turnstile.txt"] : [])];
const manifest = Object.fromEntries(names.map((n) => [n, sha256hex(readFileSync(join(to, n)))]));
writeFileSync(join(to, "app.json"), JSON.stringify(manifest, null, 2) + "\n");

// the same check the app makes when it starts
const again = JSON.parse(readFileSync(join(to, "app.json"), "utf8"));
for (const [name, hash] of Object.entries(again)) {
  if (sha256hex(readFileSync(join(to, name))) !== hash) throw new Error(`${name} does not match app.json`);
}
console.log(`web vault copied into the iOS app: ${Object.keys(again).length} files, server ${origin}, ${turnstile ? `check ${turnstile}` : "no Turnstile frame"}, World ID ${worldId ? "on" : "off"}, ${pins ? `${pins.pins.length} pins` : "not pinned"}`);
