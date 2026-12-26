// How the desktop app answers requests for the vault's origin (v0.33). Kept apart
// from Electron so it can be tested with plain Node.
//
// The web vault's files are inside the app (copied from apps/web/dist at build
// time, checked against its build.json at start-up). Requests for those files
// never reach the network, so the code that handles the master password is the
// code that was installed, not whatever the server sends today. API calls and
// the few pages that only the server has go to the server as usual.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyBuildSignature } from "./sigstore.mjs";

/** A Turnstile origin the CSP may name: one https origin, nothing else (no wildcard, no path). */
export const TURNSTILE_ORIGIN_RE = /^https:\/\/[a-z0-9.-]+(:\d+)?$/;
export const turnstileOriginOf = (v) => {
  const o = String(v ?? "").trim();
  return TURNSTILE_ORIGIN_RE.test(o) ? o : "";
};

/** World's bridge: where IDKit talks to from the vault's page (apps/server/src/cspweb.ts WORLDID_BRIDGE). */
export const WORLDID_BRIDGE = "https://bridge.worldcoin.org";

/**
 * The same policy the server sends with the web vault (apps/server/src/cspweb.ts cspWeb).
 * frame-src: the server's Turnstile check on its own origin (written into the app at build time,
 * scripts/copy-web.mjs → web/turnstile.txt), or 'self' when the server has none.
 * connect-src: World's bridge only when the server has World ID (web/worldid.txt, #2473).
 */
export const cspWeb = (turnstileOrigin, worldId = false) =>
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
  `connect-src 'self' https://api.pwnedpasswords.com${worldId ? ` ${WORLDID_BRIDGE}` : ""}; manifest-src 'self'; frame-src ${turnstileOriginOf(turnstileOrigin) || "'self'"}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; ` +
  "require-trusted-types-for 'script'";
export const CSP_WEB = cspWeb("");

/** The headers sent with the bundle's files (the CSP names the Turnstile origin and World's bridge, if any). */
export const headersFor = (turnstileOrigin, worldId = false) => ({
  "content-security-policy": cspWeb(turnstileOrigin, worldId === true),
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "cache-control": "no-store, no-transform",
});
export const HEADERS = headersFor("");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
  ".webmanifest": "application/manifest+json",
  ".json": "application/json",
};
const typeOf = (f) => TYPES[f.slice(f.lastIndexOf("."))] ?? "application/octet-stream";

/** Pages that only the server has (they are not part of the web vault's build). */
const SERVER_ONLY = ["/verify-destination", "/verify-email", "/turnstile", "/.well-known/", "/security.txt", "/mcp"];
const isServerPath = (p) => p === "/api" || p.startsWith("/api/") || SERVER_ONLY.some((s) => (s.endsWith("/") ? p.startsWith(s) : p === s || p.startsWith(s + "/")));

/**
 * Reads the bundled web vault and checks every file against build.json.
 * Throws if a file is missing or changed: the app must not start with a vault page it cannot vouch for.
 */
export function loadBundle(dir) {
  const raw = readFileSync(join(dir, "build.json"));
  const signed = checkSignature(dir, raw);
  const manifest = JSON.parse(raw.toString("utf8"));
  const files = new Map();
  for (const [name, hash] of Object.entries(manifest)) {
    if (name.includes("/") || name.includes("\\") || name.startsWith(".")) throw new Error(`bad file name in build.json: ${name}`);
    let body;
    try {
      body = readFileSync(join(dir, name));
    } catch {
      throw new Error(`the web vault inside the app is missing ${name}`);
    }
    const got = createHash("sha256").update(body).digest("hex");
    if (got !== hash) throw new Error(`the web vault inside the app was changed: ${name}`);
    files.set(name, body);
  }
  if (!files.has("index.html") || !files.has("app.js")) throw new Error("the web vault inside the app is incomplete");
  // the server's Turnstile origin, written at build time next to origin.txt (absent: frame-src 'self')
  const turnstileOrigin = existsSync(join(dir, "turnstile.txt")) ? turnstileOriginOf(readFileSync(join(dir, "turnstile.txt"), "utf8")) : "";
  // the server has World ID (written at build time: "1"; anything else, or no file: the bridge stays closed)
  const worldId = existsSync(join(dir, "worldid.txt")) && readFileSync(join(dir, "worldid.txt"), "utf8").trim() === "1";
  return { files, build: createHash("sha256").update(JSON.stringify(manifest)).digest("hex").slice(0, 16), signed, turnstileOrigin, worldId };
}

/**
 * 監査 T-13: an app built from a signed release carries release.json ({ repository }), the
 * Sigstore bundle of its build.json (build.json.sigstore.json) and Sigstore's trusted root
 * (trusted_root.json), put there by scripts/copy-web.mjs. Then build.json must carry a valid
 * signature by that repository's release workflow, or the app does not start. A build of your
 * own (no release.json) has nothing to check: null.
 */
export function checkSignature(dir, raw) {
  if (!existsSync(join(dir, "release.json"))) return null;
  const read = (n) => {
    try {
      return JSON.parse(readFileSync(join(dir, n), "utf8"));
    } catch {
      throw new Error(`the web vault inside the app is signed, but ${n} is missing or unreadable`);
    }
  };
  const rel = read("release.json");
  try {
    return verifyBuildSignature(raw, read("build.json.sigstore.json"), read("trusted_root.json"), rel.repository);
  } catch (e) {
    throw new Error(`the web vault inside the app does not carry a valid release signature: ${e.message}`);
  }
}

/**
 * What to do with a request: { local: name } to answer from the bundle, { missing: true } to
 * answer 404 without asking anyone, or { network: true }.
 * Only GET and HEAD for the vault's own origin are answered locally.
 *
 * #3348: decided by the path alone. It used to take a `navigate` flag (sec-fetch-mode / destination
 * of the request), and when that flag was not set on a reload at /items the request went out to the
 * server: the server's index.html (another build, another integrity for app.js) came back and the
 * app's own app.js was refused: the window stayed on "Loading…". Now nothing of the vault's own
 * origin that is a page or a file is ever fetched: a path without an extension is a screen of the
 * vault (the app's index.html), a path with one that the bundle does not have does not exist.
 */
export function route(bundle, origin, { url, method }) {
  const u = new URL(url);
  if (u.origin !== origin) return { network: true };
  if (method !== "GET" && method !== "HEAD") return { network: true };
  let p;
  try {
    p = decodeURIComponent(u.pathname);
  } catch {
    return { missing: true };
  }
  if (isServerPath(p)) return { network: true };
  if (p === "/" || p === "/index.html") return { local: "index.html" };
  const name = p.slice(1);
  // build.json is the server's; the app's own copy is not something to serve
  if (name === "build.json") return { network: true };
  if (bundle.files.has(name)) return { local: name };
  // a file name the app does not have (/nope.js, /old.css): not the server's to answer either
  if (p.slice(p.lastIndexOf("/") + 1).includes(".")) return { missing: true };
  // any screen of the vault (/items, /security/passkeys, /items/<id>) is the app's own page
  return { local: "index.html" };
}

/** Words that name a screen (apps/web routes); anything else in a path may be an id and is not written down. */
const SCREEN_WORD = /^[a-z][a-z-]{0,31}$/;
const SUB_SCREENS = new Set(["new", "settings", "forward", "domains", "vaults"]);
const ALL_SUB = new Set(["security", "account"]);
/**
 * The name of a screen for the log: /items/<id> → /items/*, /sharing/vaults/<id> → /sharing/vaults/*.
 * No query, no fragment, and nothing that is not a known screen word.
 */
export function pageLabel(pathname) {
  const seg = String(pathname).split("/").filter(Boolean);
  if (!seg.length) return "/";
  const out = seg.slice(0, 3).map((s, i) => {
    if (i === 0) return SCREEN_WORD.test(s) ? s : "*";
    if (i === 1) return SUB_SCREENS.has(s) || (ALL_SUB.has(seg[0]) && SCREEN_WORD.test(s)) ? s : "*";
    return "*";
  });
  return "/" + out.join("/");
}

/**
 * The log line for a request for a page of the vault's origin ("page /items/* local"), or null for
 * anything else (files of the bundle, API calls, other origins, other methods). `r` is route()'s answer.
 */
export function pageLine(origin, { url, method }, r) {
  const u = new URL(url);
  if (u.origin !== origin || (method !== "GET" && method !== "HEAD")) return null;
  if (r.local === "index.html") return `page ${pageLabel(u.pathname)} local`;
  if (r.network && u.pathname !== "/build.json" && u.pathname !== "/api" && !u.pathname.startsWith("/api/")) return `page ${pageLabel(u.pathname)} network`;
  return null;
}

/** 404 for a file name the bundle does not have, with the same headers as the bundle's files. */
export function notFound(bundle) {
  return new Response(null, { status: 404, headers: { ...headersFor(bundle.turnstileOrigin, bundle.worldId) } });
}

/** The Response for a file of the bundle. */
export function respond(bundle, name, method) {
  const body = bundle.files.get(name);
  const HEADERS = headersFor(bundle.turnstileOrigin, bundle.worldId);
  return new Response(method === "HEAD" ? null : body, {
    status: 200,
    headers: { ...HEADERS, "content-type": typeOf(name), "content-length": String(body.length) },
  });
}
