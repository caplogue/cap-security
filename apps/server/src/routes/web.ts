// ---------- web vault (static assets, served through the Worker so the headers above apply) ----------

import { type Hono } from "hono";
import { type App, isApiPath } from "../http.ts";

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
  env: { SECURITY_CONTACT?: string; SECURITY_POLICY?: string; SECURITY_ENCRYPTION?: string },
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
  app.on(["GET", "HEAD"], "*", async (c) => {
    if (isApiPath(c.req.path) || !c.env.ASSETS) return c.json({ error: "not found" }, 404);
    // The app's own screens (/items/<id>, /security/passkeys…) are one page: serve "/" for them.
    const spa = APP_PATH.test(c.req.path);
    const r = await c.env.ASSETS.fetch(spa ? new Request(new URL("/", c.req.url), c.req.raw) : c.req.raw);
    return new Response(r.body, r); // copy so the header middleware can modify it
  });
}

/** Paths of the web app's screens (apps/web/src/ui/router.ts); each loads the app's page. */
const APP_PATH = /^\/(items|aliases|sharing|security|account|support)(\/[A-Za-z0-9_-]+){0,2}\/?$|^\/(check|trash)\/?$/;
