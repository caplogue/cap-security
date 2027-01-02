// CAP SECURITY server: stores ciphertext, sessions and an audit log. Nothing more.
// This file wires the middleware and registers the routes (src/routes/) in their original order.
import { edition } from "./edition.ts";
export * from "./classes.ts";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { type Config, ConfigError, type Env, ONION_ORIGIN_RE, POLICY, loadConfig, worldIdConfigured } from "./config.ts";
import { handleEmail } from "./email.ts";
import { sweep as sweepAttachments } from "./attachments.ts";
import { updateRequired } from "./appversion.ts";
import { type App, isApiPath, releaseAttempts, requireClientIp, securityEvents, setAdminHook, viaRelay } from "./http.ts";
import { authRoutes } from "./routes/auth.ts";
import { inviteRoutes } from "./routes/invites.ts";
import { approvalRoutes } from "./approval.ts";
import { accountRoutes } from "./routes/account.ts";
import { vaultRoutes } from "./routes/vaults.ts";
import { memberRoutes } from "./routes/members.ts";
import { emergencyRoutes } from "./routes/emergency.ts";
import { itemRoutes, purgeHistory, purgeTrash } from "./routes/items.ts";
import { fillStock } from "./aliasstock.ts";
import { attachmentRoutes } from "./routes/attachments.ts";
import { sessionRoutes } from "./routes/sessions.ts";
import { CANCEL_RECOVERY_PATH, recoveryRoutes } from "./routes/recovery.ts";
import { passkeyRoutes } from "./routes/passkeys.ts";
import { conformanceRoutes } from "./fido/conformance.ts";
import { keyOnlyRoutes } from "./routes/keyonly.ts";
import { keyPinRoutes } from "./routes/keypin.ts";
import { auditOffRoutes } from "./routes/auditoff.ts";
import { devicePinRoutes } from "./routes/devicepin.ts";
import { securityKeyRoutes } from "./routes/seckeys.ts";
import { loginDeviceRoutes } from "./logindevice.ts";
import { worldIdRoutes } from "./worldid.ts";
import { cspWeb } from "./cspweb.ts";
import { secondFactorRoutes } from "./second.ts";
import { aliasRoutes } from "./routes/aliases.ts";
import { mcpTokenRoutes } from "./routes/mcp-tokens.ts";
import { deviceApprovalRoutes } from "./routes/approvals.ts";
import { serviceAccountRoutes } from "./routes/service-accounts.ts";
import { pqProgressRoutes } from "./routes/pqprogress.ts";
import { mcpRemoteRoutes } from "./routes/mcp-remote.ts";
import { ssoRoutes } from "./routes/sso.ts";
import { scimRoutes } from "./routes/scim.ts";
import { PINNED, REVALIDATED, webRoutes } from "./routes/web.ts";
import { supportRoutes } from "./routes/support.ts";
import { passkeySiteRoutes, refreshPasskeySites } from "./passkeysites.ts";
import { auditKey, auditRetention, auditRoutes, retentionCfg } from "./auditchain.ts";
import { d1Store, forwardAudit, watchCfg } from "./logwatch.ts";
import { dataRetention } from "./datakeep.ts";
import { CSP_VERIFY, destRoutes, VERIFY_PATH } from "./destcheck.ts";
import { countD1, requestLogLine } from "./d1count.ts";
import { cspTurnstile, EMAIL_PATH, emailRoutes, purgeUnverified, TURNSTILE_PATH, turnstileParent } from "./emailcheck.ts";

const app = new Hono<App>();
setAdminHook(edition.onAdmin);

// ---------- middleware ----------

// API responses load nothing. The web vault may load only its own SRI-pinned
// script and stylesheet, compile Argon2id's WebAssembly, and call this origin.
// Where the browser reports CSP violations (the operator's watchdog). Empty: no reports.
const CSP_REPORT = "";
const CSP_API = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
// Every policy names the report location (ASVS V3.4.7): the API, the confirmation pages and the Turnstile frame too.
const withReport = (csp: string) =>
  CSP_REPORT && !csp.includes("report-uri") ? `${csp}; report-uri ${CSP_REPORT}; report-to login-guard` : csp;
// the web vault's policy: src/cspweb.ts (the report location is added by withReport, as for every policy)

// One log line per request for Workers Logs (wrangler.jsonc "observability"): method, host, path, status, time.
// Never the query string (one-time tokens: ?t=, SSO ?code=), headers, body or the client's IP.
// #3355 (点検書 P12・設計 D8): also where it ran (colo: the data center request.cf names; with Smart Placement the
// client sees the placement in Cf-Placement) and the D1 round trips with their time (d1, d1_ms). No account id.
app.use("*", async (c, next) => {
  const t0 = Date.now();
  const d1 = c.env?.DB ? countD1(c.env.DB) : null;
  if (d1) c.env = { ...c.env, DB: d1.db };
  try {
    await next();
  } finally {
    console.log(requestLogLine(c.req.method, c.req.url, c.res?.status ?? 0, Date.now() - t0, (c.req.raw as { cf?: unknown }).cf, d1?.counter ?? null));
  }
});

app.use("*", async (c, next) => {
  // the Turnstile check's own host (TURNSTILE_ORIGIN) answers that one page only: the vault never runs there
  const checkHost = turnstileParent(c.env) !== "" && new URL(c.req.url).origin === c.env.TURNSTILE_ORIGIN;
  try {
    if (checkHost && c.req.path !== TURNSTILE_PATH) c.res = c.text("not found", 404);
    else await next();
  } finally {
    // ASVS V15.4.2 (#1497): a credential check's try that did not fail comes back off the failure counts
    await releaseAttempts(c);
  }
  const h = c.res.headers;
  h.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  const path = c.req.path;
  const nonce = h.get("x-cap-nonce");
  h.delete("x-cap-nonce");
  h.set(
    "Content-Security-Policy",
    withReport(
      // the "it was me" page (src/cloud/pmlink.ts) is under /api/ but is a page with a POST form (#5405)
      path.startsWith("/api/pmlink/notice/")
        ? CSP_VERIFY
        : isApiPath(path)
        ? CSP_API
        : path === VERIFY_PATH || path === EMAIL_PATH || path === CANCEL_RECOVERY_PATH
          ? CSP_VERIFY
          : path === TURNSTILE_PATH && nonce
            ? cspTurnstile(nonce, checkHost ? turnstileParent(c.env) : "'self'")
            : cspWeb(turnstileParent(c.env) ? c.env.TURNSTILE_ORIGIN! : "", worldIdConfigured(c.env)),
    ),
  );
  if (CSP_REPORT && h.get("Content-Security-Policy")?.includes(CSP_REPORT)) h.set("Reporting-Endpoints", `login-guard="${CSP_REPORT}"`);
  h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  h.set("X-Content-Type-Options", "nosniff");
  // the Turnstile page alone is framed, by the vault itself
  // (on its own host the check is framed cross-origin: frame-ancestors names the vault, no X-Frame-Options)
  if (!(checkHost && path === TURNSTILE_PATH)) h.set("X-Frame-Options", path === TURNSTILE_PATH ? "SAMEORIGIN" : "DENY");
  // #3365: a page with a POST form says same-origin (with no-referrer the browser sends that form with "Origin: null");
  // it still sends no Referer to another site. Every other response: no-referrer.
  if (h.get("Referrer-Policy") !== "same-origin") h.set("Referrer-Policy", "no-referrer");
  h.set("Cross-Origin-Opener-Policy", "same-origin");
  // the vault (require-corp) embeds the check's own host cross-origin
  h.set("Cross-Origin-Resource-Policy", checkHost && path === TURNSTILE_PATH ? "cross-origin" : "same-origin");
  // cross-origin isolation (audit T-26): nothing cross-origin loads without opting in. The Turnstile
  // frame (same-origin, carrying this header too) and its challenges.cloudflare.com widget work under it.
  h.set("Cross-Origin-Embedder-Policy", "require-corp");
  // no-transform: a proxy in front (Cloudflare's analytics, for one) must not add scripts to these pages.
  // #3350: /app.js and /app.css are pinned by index.html's SRI (a changed copy does not run): kept and revalidated by ETag.
  // #4344: /app.js?v=<v> whose v is the file served (routes/web.ts pinnedVersion): kept for good, no 304 round trip
  const pinned = h.get(PINNED) === "1";
  h.delete(PINNED);
  h.set("Cache-Control", REVALIDATED.has(path) && c.res.status < 400 ? (pinned ? "public, max-age=31536000, immutable" : "no-cache") : "no-store, no-transform");
  // Tor Browser offers the onion entrance (docs/onion.md) on the pages people open, not on the API.
  const onion = c.env.ONION_ORIGIN ?? "";
  if (onion && ONION_ORIGIN_RE.test(onion) && (c.env.ONION_RELAY_KEY ?? "").length >= 32 && !isApiPath(path) && !viaRelay(c)) {
    const u = new URL(c.req.url);
    h.set("Onion-Location", onion + u.pathname + u.search);
  }
});

/** File uploads carry their own size rule (the edition's rule; none in the open edition). */
const isUpload = (c: Context) => c.req.method === "PUT" && c.req.path.startsWith("/api/attachments/");
const jsonBodyLimit = bodyLimit({ maxSize: POLICY.maxBodyBytes, onError: (c) => c.json({ error: "body too large" }, 413) });
for (const path of ["/api/*", "/mcp"]) {
  app.use(path, requireClientIp);
  app.use(path, (c, next) => (isUpload(c) ? next() : jsonBodyLimit(c, next)));
  app.use(path, async (c, next) => {
    c.set("cfg", loadConfig(c.env));
    await next();
  });
  app.use(path, securityEvents);
}
// MASVS-CODE-2 (#1518): a phone app older than MIN_APP gets nothing but /api/health (which tells it to update)
app.use("/api/*", async (c, next) => {
  if (c.req.path === "/api/health") return next();
  const old = updateRequired(c.req.header("user-agent") ?? "");
  if (old) return c.json({ error: "update required", update: old }, 426);
  await next();
});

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
  // #5715: the FIDO conformance tool's four calls, only where FIDO_CONFORMANCE=1 (a test server); 404 elsewhere
  conformanceRoutes,
  authRoutes,
  inviteRoutes,
  approvalRoutes,
  accountRoutes,
  vaultRoutes,
  memberRoutes,
  emergencyRoutes,
  itemRoutes,
  attachmentRoutes,
  sessionRoutes,
  recoveryRoutes,
  passkeyRoutes,
  keyOnlyRoutes,
  keyPinRoutes,
  auditOffRoutes,
  devicePinRoutes,
  worldIdRoutes,
  securityKeyRoutes,
  loginDeviceRoutes,
  secondFactorRoutes,
  aliasRoutes,
  mcpTokenRoutes,
  deviceApprovalRoutes,
  serviceAccountRoutes,
  pqProgressRoutes,
  mcpRemoteRoutes,
  (a: typeof app) => edition.routes(a),
  supportRoutes,
  auditRoutes,
  ssoRoutes,
  scimRoutes,
  destRoutes,
  emailRoutes,
  passkeySiteRoutes,
  webRoutes,
]) {
  register(app);
}

export default {
  fetch: app.fetch,
  email: (message, env) => handleEmail(message, env),
  scheduled: async (event, env, ctx) => {
    let cfg: Config;
    try {
      cfg = loadConfig(env);
    } catch {
      return;
    }
    if (edition.ownCron?.(event.cron, env, cfg, ctx)) return;
    // Attachments of deleted items, never-saved uploads and gone vaults (both editions).
    if (env.FILES) ctx.waitUntil(sweepAttachments(env.DB, env.FILES).then((n) => console.log("attachments swept", n)));
    // Rows that only matter for a while: closed rate-limit windows, sessions past their limits, unused challenges.
    const now = Date.now();
    ctx.waitUntil(
      env.DB.batch([
        env.DB.prepare("DELETE FROM login_limit WHERE window_start < ?").bind(now - 24 * 60 * 60 * 1000),
        env.DB.prepare("DELETE FROM session WHERE (keep = 0 AND (created_at < ? OR last_seen_at < ?)) OR created_at < ? OR last_seen_at < ?").bind(now - POLICY.sessionAbsoluteMs, now - POLICY.sessionIdleMs, now - POLICY.keepAbsoluteMs, now - POLICY.keepIdleMs),
        env.DB.prepare("DELETE FROM webauthn_challenge WHERE expires_at < ?").bind(now),
        // #3369: refusals per hour and route, kept 8 days (the hosted alert reads 7)
        env.DB.prepare("DELETE FROM refused_hour WHERE hour < ?").bind(Math.floor(now / 3_600_000) - 8 * 24),
      ]).then((r) => console.log("expired rows", r.map((x) => x.meta.changes).join("/"))),
    );
    // #5601: the hashes of sessions that ended, kept 7 days (a 401 for one of them is counted as "#ended"). On its
    // own, not in the batch above: until migration 0087 is on the database the table is missing, and the rest must go on.
    ctx.waitUntil(
      env.DB.prepare("DELETE FROM session_ended WHERE ended_at < ?").bind(now - 7 * 24 * 60 * 60 * 1000).run().catch((e) => console.error("session_ended clean-up", String((e as Error).message).slice(0, 200))),
    );
    // Items in the trash longer than 30 days (v0.29).
    ctx.waitUntil(purgeTrash(env.DB).then((n) => console.log("trash purged", n)));
    ctx.waitUntil(purgeHistory(env.DB).then((n) => console.log("item history purged", n)));
    // Open sign-up with EMAIL_VERIFY=1: accounts that never proved their address.
    if (cfg.verifyEmail) ctx.waitUntil(purgeUnverified(env.DB).then((n) => console.log("unverified removed", n)));
    // The audit log: seal what is left into the chain, erase old addresses, delete old rows (src/auditchain.ts).
    ctx.waitUntil(
      auditRetention(env.DB, auditKey(env.AUDIT_KEY), retentionCfg(env), now)
        .then((r) => console.log("audit kept", JSON.stringify(r)))
        .catch((e) => console.error("audit retention", String((e as Error).message).slice(0, 200))),
    );
    // The audit rows a failed post left behind go to the log watch (src/logwatch.ts; nothing without LOGWATCH_KEY).
    ctx.waitUntil(forwardAudit(d1Store(env.DB), watchCfg(env), { maxBatches: 20 }).then((r) => (r.sent || r.failed) && console.log("logwatch forward", JSON.stringify(r))));
    // Finished invite codes and old support requests (src/datakeep.ts, ASVS V14.2.7).
    ctx.waitUntil(
      dataRetention(env.DB, now)
        .then((r) => console.log("data retention", JSON.stringify(r)))
        .catch((e) => console.error("data retention", String((e as Error).message).slice(0, 200))),
    );
    // Once a day: the list of sites that accept passkeys (src/passkeysites.ts, #1671). A failure keeps the stored list.
    if (event.cron === "0 18 * * *") {
      ctx.waitUntil(
        refreshPasskeySites(env.DB, env.PASSKEY_SITES_URL || undefined).then((r) => console.log("passkey sites", JSON.stringify(r))),
      );
    }
    // Ready-made relayed aliases (src/aliasstock.ts).
    ctx.waitUntil(fillStock(env.DB, cfg).then((n) => console.log("alias stock added", n)));
    edition.scheduled(env, cfg, ctx);
  },
} satisfies ExportedHandler<Env>;
