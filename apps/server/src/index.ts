// CAP SECURITY server: stores ciphertext, sessions and an audit log. Nothing more.
// This file wires the middleware and registers the routes (src/routes/) in their original order.
import { edition } from "./edition.ts";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { type Config, ConfigError, type Env, POLICY, loadConfig } from "./config.ts";
import { handleEmail } from "./email.ts";
import { sweep as sweepAttachments } from "./attachments.ts";
import { type App, isApiPath } from "./http.ts";
import { authRoutes } from "./routes/auth.ts";
import { inviteRoutes } from "./routes/invites.ts";
import { accountRoutes } from "./routes/account.ts";
import { vaultRoutes } from "./routes/vaults.ts";
import { memberRoutes } from "./routes/members.ts";
import { emergencyRoutes } from "./routes/emergency.ts";
import { itemRoutes, purgeTrash } from "./routes/items.ts";
import { fillStock } from "./aliasstock.ts";
import { attachmentRoutes } from "./routes/attachments.ts";
import { sessionRoutes } from "./routes/sessions.ts";
import { recoveryRoutes } from "./routes/recovery.ts";
import { passkeyRoutes } from "./routes/passkeys.ts";
import { securityKeyRoutes } from "./routes/seckeys.ts";
import { aliasRoutes } from "./routes/aliases.ts";
import { mcpTokenRoutes } from "./routes/mcp-tokens.ts";
import { mcpRemoteRoutes } from "./routes/mcp-remote.ts";
import { ssoRoutes } from "./routes/sso.ts";
import { scimRoutes } from "./routes/scim.ts";
import { webRoutes } from "./routes/web.ts";
import { supportRoutes } from "./routes/support.ts";
import { CSP_VERIFY, destRoutes, VERIFY_PATH } from "./destcheck.ts";
import { cspTurnstile, EMAIL_PATH, emailRoutes, purgeUnverified, TURNSTILE_PATH } from "./emailcheck.ts";

const app = new Hono<App>();

// ---------- middleware ----------

// API responses load nothing. The web vault may load only its own SRI-pinned
// script and stylesheet, compile Argon2id's WebAssembly, and call this origin.
const CSP_API = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
const CSP_WEB =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self' https://api.pwnedpasswords.com; manifest-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; " +
  "require-trusted-types-for 'script'";


app.use("*", async (c, next) => {
  await next();
  const h = c.res.headers;
  h.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  const path = c.req.path;
  const nonce = h.get("x-cap-nonce");
  h.delete("x-cap-nonce");
  h.set(
    "Content-Security-Policy",
    isApiPath(path)
      ? CSP_API
      : path === VERIFY_PATH || path === EMAIL_PATH
        ? CSP_VERIFY
        : path === TURNSTILE_PATH && nonce
          ? cspTurnstile(nonce)
          : CSP_WEB,
  );
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  h.set("X-Content-Type-Options", "nosniff");
  // the Turnstile page alone is framed, by the vault itself
  h.set("X-Frame-Options", path === TURNSTILE_PATH ? "SAMEORIGIN" : "DENY");
  h.set("Referrer-Policy", "no-referrer");
  h.set("Cross-Origin-Opener-Policy", "same-origin");
  h.set("Cross-Origin-Resource-Policy", "same-origin");
  // no-transform: a proxy in front (Cloudflare's analytics, for one) must not add scripts to these pages
  h.set("Cache-Control", "no-store, no-transform");
});

/** File uploads carry their own size rule (the edition's rule; none in the open edition). */
const isUpload = (c: Context) => c.req.method === "PUT" && c.req.path.startsWith("/api/attachments/");
const jsonBodyLimit = bodyLimit({ maxSize: POLICY.maxBodyBytes, onError: (c) => c.json({ error: "body too large" }, 413) });
for (const path of ["/api/*", "/mcp"]) {
  app.use(path, (c, next) => (isUpload(c) ? next() : jsonBodyLimit(c, next)));
  app.use(path, async (c, next) => {
    c.set("cfg", loadConfig(c.env));
    await next();
  });
}

app.onError((err, c) => {
  if (err instanceof ConfigError) {
    console.error(err.message);
    return c.json({ error: "server misconfigured" }, 500);
  }
  console.error(err);
  return c.json({ error: "internal error" }, 500);
});

app.notFound((c) => c.json({ error: "not found" }, 404));

// ---------- routes (registered in this order; web is the catch-all and goes last) ----------

for (const register of [
  authRoutes,
  inviteRoutes,
  accountRoutes,
  vaultRoutes,
  memberRoutes,
  emergencyRoutes,
  itemRoutes,
  attachmentRoutes,
  sessionRoutes,
  recoveryRoutes,
  passkeyRoutes,
  securityKeyRoutes,
  aliasRoutes,
  mcpTokenRoutes,
  mcpRemoteRoutes,
  (a: typeof app) => edition.routes(a),
  supportRoutes,
  ssoRoutes,
  scimRoutes,
  destRoutes,
  emailRoutes,
  webRoutes,
]) {
  register(app);
}

export default {
  fetch: app.fetch,
  email: (message, env) => handleEmail(message, env),
  scheduled: async (_event, env, ctx) => {
    let cfg: Config;
    try {
      cfg = loadConfig(env);
    } catch {
      return;
    }
    // Attachments of deleted items, never-saved uploads and gone vaults (both editions).
    if (env.FILES) ctx.waitUntil(sweepAttachments(env.DB, env.FILES).then((n) => console.log("attachments swept", n)));
    // Rows that only matter for a while: closed rate-limit windows, sessions past their limits, unused challenges.
    const now = Date.now();
    ctx.waitUntil(
      env.DB.batch([
        env.DB.prepare("DELETE FROM login_limit WHERE window_start < ?").bind(now - 24 * 60 * 60 * 1000),
        env.DB.prepare("DELETE FROM session WHERE created_at < ? OR last_seen_at < ?").bind(now - POLICY.sessionAbsoluteMs, now - POLICY.sessionIdleMs),
        env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(now),
      ]).then((r) => console.log("expired rows", r.map((x) => x.meta.changes).join("/"))),
    );
    // Items in the trash longer than 30 days (v0.29).
    ctx.waitUntil(purgeTrash(env.DB).then((n) => console.log("trash purged", n)));
    // Open sign-up with EMAIL_VERIFY=1: accounts that never proved their address.
    if (cfg.verifyEmail) ctx.waitUntil(purgeUnverified(env.DB).then((n) => console.log("unverified removed", n)));
    // Ready-made relayed aliases (src/aliasstock.ts).
    ctx.waitUntil(fillStock(env.DB, cfg).then((n) => console.log("alias stock added", n)));
    edition.scheduled(env, cfg, ctx);
  },
} satisfies ExportedHandler<Env>;
