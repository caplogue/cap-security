// ---------- web vault (static assets, served through the Worker so the headers above apply) ----------

import { type Hono } from "hono";
import { type App, isApiPath } from "../http.ts";
import { allowConfigured, out } from "../outbound.ts";

const DAY = 864e5;
/** How far ahead Expires is set. It is written on every request, so it never lapses while the server runs. */
export const SECURITY_TXT_DAYS = 180;
const okUri = (v: string | undefined, schemes: string[]) => {
  if (!v || /[\r\n]/.test(v)) return null;
  try {
    return schemes.includes(new URL(v).protocol) ? v : null;
  } catch {
    return null;
  }
};

/** RFC 9116. Only when the operator says where reports go: a self-hosted server must not send them to us. */
export function securityTxt(
  env: { SECURITY_CONTACT?: string; SECURITY_POLICY?: string; SECURITY_ENCRYPTION?: string; SECURITY_ACKNOWLEDGMENTS?: string },
  requestUrl: string,
  origin: string,
  now = Date.now(),
): string | null {
  const contact = okUri(env.SECURITY_CONTACT, ["mailto:", "https:"]);
  if (!contact) return null;
  const policy = okUri(env.SECURITY_POLICY, ["https:"]);
  const expires = new Date(Math.floor((now + SECURITY_TXT_DAYS * DAY) / DAY) * DAY).toISOString().replace(".000Z", "Z");
  const lines = [
    `Contact: ${contact}`,
    `Expires: ${expires}`,
    "Preferred-Languages: en, ja",
    `Canonical: ${new URL("/.well-known/security.txt", origin || requestUrl).toString()}`,
  ];
  if (policy) lines.push(`Policy: ${policy}`);
  const encryption = okUri(env.SECURITY_ENCRYPTION, ["https:"]);
  if (encryption) lines.push(`Encryption: ${encryption}`);
  const thanks = okUri(env.SECURITY_ACKNOWLEDGMENTS, ["https:"]);
  if (thanks) lines.push(`Acknowledgments: ${thanks}`);
  return lines.join("\n") + "\n";
}

/** The operator's OpenPGP public key for reports (/.well-known/pgp-key.txt). Only an armored public key block, never anything else. */
export function pgpKey(env: { SECURITY_PGP_KEY?: string }): string | null {
  const k = (env.SECURITY_PGP_KEY ?? "").replace(/\r\n/g, "\n").trim();
  if (!/^-----BEGIN PGP PUBLIC KEY BLOCK-----\n[\s\S]+\n-----END PGP PUBLIC KEY BLOCK-----$/.test(k)) return null;
  if (/PRIVATE KEY/.test(k) || k.split("-----BEGIN").length !== 2) return null;
  return k + "\n";
}

/**
 * Apple's associated-domains file, so the operator's own iOS app (apps/ios) can use this server's
 * passkeys (webcredentials). Only the app IDs the operator names: "TEAMID.bundle.id", comma-separated.
 */
export function appleAppSiteAssociation(env: { APPLE_APP_IDS?: string }): string | null {
  const ids = (env.APPLE_APP_IDS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!ids.length || ids.some((id) => !/^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(id))) return null;
  return JSON.stringify({ webcredentials: { apps: [...new Set(ids)] } });
}

export function webRoutes(app: Hono<App>) {
  app.on(["GET", "HEAD"], ["/.well-known/apple-app-site-association", "/apple-app-site-association"], (c) => {
    const body = appleAppSiteAssociation(c.env);
    if (!body) return c.json({ error: "not found" }, 404);
    return c.body(body, 200, { "content-type": "application/json" });
  });
  app.on(["GET", "HEAD"], "/.well-known/pgp-key.txt", (c) => {
    const key = pgpKey(c.env);
    if (!key) return c.json({ error: "not found" }, 404);
    return c.body(key, 200, { "content-type": "text/plain; charset=utf-8" });
  });
  app.on(["GET", "HEAD"], ["/.well-known/security.txt", "/security.txt"], (c) => {
    const txt = securityTxt(c.env, c.req.url, c.env.PUBLIC_ORIGIN ?? "");
    if (!txt) return c.json({ error: "not found" }, 404);
    if (c.req.path === "/security.txt") return c.redirect("/.well-known/security.txt", 301);
    return c.body(txt, 200, { "content-type": "text/plain; charset=utf-8" });
  });
  // The operator's legal pages on this host too (#1549: payment providers ask for the commercial-transactions
  // notice on the shop's own domain, reachable from its top page). Copied from LEGAL_PAGES_ORIGIN; its stylesheet is
  // served from here so the vault's CSP ('self') and cross-origin isolation still hold. Links go back there.
  app.on(["GET", "HEAD"], ["/legal", "/legal/", "/terms", "/terms/", "/privacy", "/privacy/", "/legal-assets/style.css"], async (c) => {
    const site = okUri(c.env.LEGAL_PAGES_ORIGIN, ["https:"]);
    if (!site) return c.json({ error: "not found" }, 404);
    // the allowlist is filled from the env by loadConfig, which this route does not run: a fresh isolate whose first
    // request is a legal page would refuse LEGAL_PAGES_ORIGIN and send the visitor away (half the requests in production)
    allowConfigured(c.env);
    return legalPage(new URL(site).origin, c.req.path, new URL(c.req.url).search, fetch, { ios: legalForIos(c.req.header("user-agent"), c.req.query("app")) });
  });
  app.on(["GET", "HEAD"], "*", async (c) => {
    if (isApiPath(c.req.path) || !c.env.ASSETS || !servable(c.req.path)) return c.json({ error: "not found" }, 404);
    // The app's own screens (/items/<id>, /security/passkeys…) are one page: serve "/" for them.
    const spa = APP_PATH.test(c.req.path);
    const r = await c.env.ASSETS.fetch(spa ? new Request(new URL("/", c.req.url), c.req.raw) : c.req.raw);
    if (REVALIDATED.has(c.req.path)) {
      const res = bundle(c.req.raw, r);
      // #4344: index.html names /app.js?v=<version>: when that is the file served here, the browser may keep it for good
      if (res.status < 400 && (await pinnedVersion(c.env.ASSETS, c.req.url))) res.headers.set(PINNED, "1");
      return res;
    }
    return withCharset(new Response(r.body, r)); // copy so the header middleware can modify it
  });
}

/**
 * #3350 (speed audit 2026-12-25 P3/D3): the two big files index.html pins by SRI. They are kept by the browser and
 * checked again on every load (Cache-Control: no-cache in src/index.ts; a 304 when the ETag still matches), and sent
 * gzip-compressed (1.72 MB → about 0.53 MB). Everything else stays no-store, no-transform.
 */
export const REVALIDATED = new Set(["/app.js", "/app.css"]);

/**
 * #4344 (open's first screen, 650 ms before the first API request): index.html links /app.js?v=<v> and /app.css?v=<v>,
 * v = the first 16 hex of the file's sha256 (apps/web/scripts/build.mjs, the same hash build.json names). Such a name
 * is sent as kept for good (src/index.ts: max-age a year, immutable), so a reload makes no 304 round trip for it.
 * **Only when v is the file this deployment serves** (read from its own build.json): a page of a newer build that
 * reaches an older copy of the Worker during a deployment gets the old file under the new name, which must not be
 * kept (its SRI fails; kept, it would fail for good). Then the answer stays no-cache, as without ?v=.
 */
export const PINNED = "x-cap-pinned";
let built: Promise<Record<string, string> | null> | null = null;
export async function pinnedVersion(assets: { fetch: (r: Request) => Promise<Response> }, url: string): Promise<boolean> {
  const u = new URL(url);
  const v = u.searchParams.get("v") ?? "";
  if (!/^[0-9a-f]{16}$/.test(v) || [...u.searchParams.keys()].length !== 1) return false;
  built ??= assets
    .fetch(new Request(new URL("/build.json", u)))
    .then((r) => (r.ok ? (r.json() as Promise<Record<string, string>>) : null))
    .catch(() => null)
    .then((j) => (j ? j : ((built = null), null)));
  const files = await built;
  const want = files?.[u.pathname.slice(1)];
  return typeof want === "string" && want.startsWith(v);
}

const tagOf = (t: string) => t.trim().replace(/^W\//, "");
/** If-None-Match names this ETag (or "*"): RFC 9110 13.1.2, the weak comparison. */
export function notModified(ifNoneMatch: string | null, etag: string | null): boolean {
  if (!ifNoneMatch || !etag) return false;
  const want = tagOf(etag);
  return ifNoneMatch.split(",").some((t) => t.trim() === "*" || tagOf(t) === want);
}

/** /app.js and /app.css: a 304 when the browser's copy is current, else the file, gzip when the browser takes it. */
export function bundle(req: Request, r: Response): Response {
  const h = new Headers(r.headers);
  h.append("vary", "Accept-Encoding");
  const etag = h.get("etag");
  if ((r.status === 200 || r.status === 304) && notModified(req.headers.get("if-none-match"), etag)) {
    const keep = new Headers();
    for (const k of ["etag", "vary", "last-modified"]) if (h.has(k)) keep.set(k, h.get(k)!);
    return new Response(null, { status: 304, headers: keep });
  }
  if (r.status !== 200 || !r.body || h.has("content-encoding") || req.method === "HEAD" || !/\bgzip\b/i.test(req.headers.get("accept-encoding") ?? "")) {
    return withCharset(new Response(r.body, { status: r.status, statusText: r.statusText, headers: h }));
  }
  h.set("content-encoding", "gzip");
  h.delete("content-length");
  // the stored form differs from the plain file: the same tag marked weak (RFC 9110 8.8.3), still equal on revalidation
  if (etag && !etag.startsWith("W/")) h.set("etag", "W/" + etag);
  // encodeBody "manual": the bytes are already gzip; the Workers runtime must not encode them again
  return withCharset(new Response(r.body.pipeThrough(new CompressionStream("gzip")), { status: 200, headers: h, encodeBody: "manual" } as ResponseInit));
}

/** Text assets name their encoding (ASVS V4.1.1, #1463): text/* and JavaScript without a charset get "; charset=utf-8". */
export function withCharset(res: Response): Response {
  const ct = res.headers.get("content-type");
  if (ct && /^(text\/|application\/(javascript|json|manifest\+json)|image\/svg\+xml)/i.test(ct) && !/;\s*charset=/i.test(ct)) {
    res.headers.set("content-type", `${ct}; charset=utf-8`);
  }
  return res;
}

/**
 * ASVS V13.4.7 (#1491): only the kinds of file the web vault is made of are handed out. A path whose last part has an
 * extension must have one of these (or be one of the named files), and no part may start with a dot; anything else that might end up in the build
 * folder (source maps, notes, backups, dotfiles) is 404. Paths without an extension are pages ("/", "/compare").
 */
const ASSET_EXT = /\.(html|js|css|png|ico|svg|webmanifest|wasm)$/i;
const ASSET_FILES = new Set(["/build.json"]);
export function servable(path: string): boolean {
  if (/(^|\/)\./.test(path)) return false; // dotfiles and dot-folders (.git, .env)
  const last = path.slice(path.lastIndexOf("/") + 1);
  if (!last.includes(".")) return true;
  return ASSET_EXT.test(last) || ASSET_FILES.has(path);
}

/** Paths of the web app's screens (apps/web/src/ui/router.ts); each loads the app's page. */
const APP_PATH = /^\/(items|aliases|sharing|security|account|support)(\/[A-Za-z0-9_-]+){0,2}\/?$|^\/(check|trash)\/?$/;

/** apps/ios names itself in the user agent (VaultViewController applicationNameForUserAgent; the AutoFill extension too). */
export const IOS_APP = /CAPSecurityiOS\//;
/** The iOS app's copy of a legal page: inside the app (its user agent), or opened by the app in Safari with ?app=ios (#5470). */
export const legalForIos = (ua: string | undefined, app: string | undefined) => IOS_APP.test(ua ?? "") || app === "ios";

/**
 * #3560 (App Store guideline 3.1.1): opened inside the iOS app, the public site's header and footer (their menus reach the
 * pricing page) are taken away, a link to the pricing or sign-up page becomes plain text and a link back to the vault
 * takes the header's place. The text of the page itself is not changed. (The links to the legal pages then stay on this host.)
 */
export function forIosApp(html: string): string {
  return html
    .replace(/<header class="pbh"[\s\S]*?<\/header>/g, '<p class="app-back"><a href="/" data-testid="legal-back">← 保管庫に戻る</a></p>')
    .replace(/<footer class="pbf"[\s\S]*?<\/footer>/g, "")
    .replace(/<a\b[^>]*\bhref="[^"]*\/(?:pricing|signup|checkout)\b[^"]*"[^>]*>([\s\S]*?)<\/a>/g, "$1");
}
/** Same-site paths left on this host: the stylesheet, and in the iOS app the vault's top and the legal pages. */
const STAY = /^legal-assets\//;
const STAY_IOS = /^(?:legal-assets\/|(?:legal|terms|privacy)\/?(?:#.*)?$|$)/;

/** One of the operator's legal pages (or their stylesheet), fetched from the public site and made to load from here. */
export async function legalPage(site: string, path: string, search: string, get: typeof fetch = fetch, o: { ios?: boolean } = {}): Promise<Response> {
  const css = path === "/legal-assets/style.css";
  const page = css ? "/style.css" : path.replace(/\/?$/, "/");
  let r: Response;
  try {
    r = await out("legal", { fetch: get })(site + page + (css ? search : ""), { headers: { accept: css ? "text/css" : "text/html" }, cf: { cacheTtl: 600, cacheEverything: true } } as RequestInit);
  } catch {
    r = new Response(null, { status: 502 });
  }
  // a fresh redirect (Response.redirect's headers are immutable and the security-header middleware sets more: 500)
  if (!r.ok) return css ? new Response("", { status: 404 }) : new Response(null, { status: 302, headers: { location: site + page } });
  if (css) return new Response(await r.text(), { status: 200, headers: { "content-type": "text/css; charset=utf-8" } });
  const stay = o.ios ? STAY_IOS : STAY;
  const html = (o.ios ? forIosApp(await r.text()) : await r.text())
    // the stylesheet from here; every other same-site link (pages, icons) back to the public site
    .replace(/href="\/style\.css(\?[^"]*)?"/g, (_m, q: string | undefined) => `href="/legal-assets/style.css${q ?? ""}"`)
    .replace(/(href|src)="\/([^"]*)"/g, (m, a: string, rest: string) => (stay.test(rest) ? m : `${a}="${site}/${rest}"`));
  return new Response(html, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
}
