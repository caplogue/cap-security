// Open sign-up, guarded (v0.28): Cloudflare Turnstile on /api/register and a
// mailed link that proves the email address.
//
// Turnstile runs in its own small page (/turnstile), framed by the vault: the
// vault page itself keeps loading no third-party script. The framed page passes
// the token up with postMessage to this origin only.
//
// With EMAIL_VERIFY=1 an account made through open sign-up starts unproven. It
// can sign in and keep items, but not share, use aliases, emergency access,
// family, domains or billing (http.ts needsVerified), and it is removed after
// UNVERIFIED_TTL_MS so an address typed by someone else is freed again. The link
// opens a page with a button (a form POST: mail scanners that follow links do not
// confirm it); only the token's SHA-256 is stored.
import { type Hono } from "hono";
import { toB64url, utf8 } from "@cap/core/encoding";
import type { Config, Env } from "./config.ts";
import { loadConfig, TURNSTILE_ORIGIN_RE } from "./config.ts";
import { escHtml, msg, page } from "./destcheck.ts";
import { type App, audit, type C, ipOf, json, overLimit, requireSession } from "./http.ts";
import { sendPlain } from "./relay.ts";
import { normEmail, randomToken, sha256Hex } from "./util.ts";
import { out } from "./outbound.ts";

export const EMAIL_PATH = "/verify-email";
export const TURNSTILE_PATH = "/turnstile";
export const EMAIL_LINK_MS = 24 * 3600_000;
export const EMAIL_RESEND_MS = 60_000;
export const EMAIL_MAX_PER_WINDOW = 5;
/** An account that never proves its address is removed after this long. */
export const UNVERIFIED_TTL_MS = 7 * 24 * 3600_000;

/**
 * The framed Turnstile page: Cloudflare's script and frame only. It may be framed by the vault
 * only: this origin, or (TURNSTILE_ORIGIN, MASVS-PLATFORM-2) the vault's PUBLIC_ORIGIN.
 */
export const cspTurnstile = (nonce: string, ancestor = "'self'") =>
  `default-src 'none'; script-src 'nonce-${nonce}' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; ` +
  `style-src 'unsafe-inline'; connect-src https://challenges.cloudflare.com; frame-ancestors ${ancestor}; base-uri 'none'; form-action 'none'`;

/** The vault's origin when the Turnstile page has its own origin (TURNSTILE_ORIGIN), else "". */
export function turnstileParent(env: Env): string {
  const o = env.TURNSTILE_ORIGIN ?? "";
  if (!o || !TURNSTILE_ORIGIN_RE.test(o) || !env.PUBLIC_ORIGIN) return "";
  try {
    return new URL(env.PUBLIC_ORIGIN).origin;
  } catch {
    return "";
  }
}

// ---------- Turnstile ----------

/** true = the token is good (or Turnstile is off). Each token is good once (Cloudflare's rule). */
export async function turnstileOk(cfg: Config, token: unknown, ip: string): Promise<boolean> {
  const ts = cfg.turnstile;
  if (!ts) return true;
  if (typeof token !== "string" || token.length < 1 || token.length > 2048) return false;
  try {
    const r = await out("turnstile")(ts.verifyUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ secret: ts.secret, response: token, ...(ip && ip !== "unknown" && ip !== "onion" ? { remoteip: ip } : {}) }),
    });
    if (!r.ok) return false;
    return ((await r.json()) as { success?: boolean }).success === true;
  } catch {
    return false;
  }
}

function turnstilePage(siteKey: string, nonce: string, parent: string) {
  // the token goes to the vault only: this origin, or the vault's own origin when the check has its own
  const to = parent ? JSON.stringify(parent).replace(/</g, "\\u003c") : "location.origin";
  return (
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
    `<meta name="robots" content="noindex"><title>Check</title><style>html,body{margin:0;background:transparent;overflow:hidden}</style>` +
    `<script nonce="${nonce}">` +
    // "expired" and "error" clear it
    `function cap(t){parent.postMessage({capTurnstile:t},${to})}` +
    "function capGone(){cap('')}" +
    `</script><script nonce="${nonce}" src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script></head><body>` +
    `<div class="cf-turnstile" data-sitekey="${escHtml(siteKey)}" data-callback="cap" data-expired-callback="capGone" data-error-callback="capGone"` +
    ` data-theme="auto" data-size="flexible" data-action="register"></div>` +
    // the frame's height follows the widget (a larger text size on Android, the compact form, a challenge that
    // grows): the vault sets the frame to the height posted here. Narrower than the widget's 300 px minimum →
    // the compact form, which fits 150 px.
    `<script nonce="${nonce}">(function(){var d=document.querySelector('.cf-turnstile');` +
    // only for a vault that follows the posted height (?fit=1): an older app keeps its fixed 84 px frame
    `if(innerWidth<300&&/[?&]fit=1(&|$)/.test(location.search))d.setAttribute('data-size','compact');` +
    `function h(){parent.postMessage({capTurnstileHeight:Math.ceil(document.documentElement.scrollHeight)},${to})}` +
    `if(window.ResizeObserver)new ResizeObserver(h).observe(document.body);addEventListener('load',h);h()})()</script>` +
    `</body></html>`
  );
}

// ---------- mail ----------

/** Sends a short notice through the relay sender, or the notice mail API. */
export async function sendNotice(
  env: Env,
  cfg: Config,
  to: string,
  subject: string,
  text: string,
  opts: { from?: string; replyTo?: string } = {},
): Promise<boolean> {
  try {
    if (cfg.relay) {
      await sendPlain(env, cfg.relay, cfg.appName, { to, subject, text, ...opts });
      return true;
    }
    if (cfg.mail) {
      const r = await out("mail")(`${cfg.mail.apiBase}/emails`, {
        method: "POST",
        headers: { authorization: `Bearer ${cfg.mail.key}`, "content-type": "application/json" },
        body: JSON.stringify({ from: cfg.mail.from, to: [to], subject, text, ...(opts.replyTo ? { reply_to: opts.replyTo } : {}) }),
      });
      return r.ok;
    }
  } catch (err) {
    console.error("notice mail failed", err);
  }
  return false;
}

export type EmailSend = "sent" | "wait" | "limit" | "verified" | "failed" | "off";

/** Mails a fresh link to the account's own address. `force` skips the one-minute wait (right after sign-up). */
export async function sendEmailLink(c: C, accountId: string, force = false): Promise<EmailSend> {
  const cfg = c.get("cfg");
  if (!cfg.verifyEmail) return "off";
  const row = await c.env.DB.prepare("SELECT email, email_verified_at AS v, email_sent_at AS s FROM account WHERE id = ?")
    .bind(accountId)
    .first<{ email: string; v: number | null; s: number | null }>();
  if (!row) return "failed";
  if (row.v) return "verified";
  const now = Date.now();
  if (!force && row.s && now - row.s < EMAIL_RESEND_MS) return "wait";
  if (await overLimit(c, `emaillink:${accountId}`, EMAIL_MAX_PER_WINDOW)) return "limit";
  const token = toB64url(randomToken());
  await c.env.DB.prepare("UPDATE account SET email_token_hash = ?, email_sent_at = ? WHERE id = ?")
    .bind(await sha256Hex(utf8(token)), now, accountId)
    .run();
  const link = `${new URL(cfg.publicOrigin || c.req.url).origin}${EMAIL_PATH}?t=${token}`;
  const app = cfg.appName;
  const ok = await sendNotice(
    c.env,
    cfg,
    row.email,
    `${app}: confirm your email address / メールアドレスの確認`,
    [
      `An account on ${app} was created with this address.`,
      "Open the link below and press the button to confirm it. The link works for 24 hours.",
      "Unconfirmed accounts are removed 7 days after they were made.",
      "If it was not you, ignore this mail.",
      "",
      `${app} で、このメールアドレスのアカウントが作られました。`,
      "下のリンクを開き、ボタンを押すと確認が済みます（24 時間有効）。",
      "確認されないアカウントは、作られてから 7 日で消えます。",
      "心当たりがなければ、このメールは無視してください。",
      "",
      link,
      "",
    ].join("\n"),
  );
  if (!ok) return "failed";
  await audit(c, accountId, "email_link");
  return "sent";
}

/** One notice per address per this long, however often sign-up is tried with it. */
export const TAKEN_NOTICE_MS = 3600_000;

/**
 * Sign-up with an address that already has an account (EMAIL_VERIFY=1, 監査 T-08): the caller gets the
 * same answer as a new sign-up; the owner gets this mail, at most once an hour. The throttle row lives in
 * login_limit under a hash of the address (the daily cron clears rows older than a day).
 */
export async function noticeTakenSignup(c: C, email: string): Promise<boolean> {
  const cfg = c.get("cfg");
  const now = Date.now();
  const key = `regtaken:${await sha256Hex(utf8(email))}`;
  const claimed = await c.env.DB.prepare(
    `INSERT INTO login_limit (key, window_start, failures) VALUES (?1, ?2, 1)
     ON CONFLICT(key) DO UPDATE SET window_start = ?2, failures = 1 WHERE ?2 - login_limit.window_start >= ?3
     RETURNING failures`,
  )
    .bind(key, now, TAKEN_NOTICE_MS)
    .first<{ failures: number }>();
  if (!claimed) return false;
  const app = cfg.appName;
  return sendNotice(
    c.env,
    cfg,
    email,
    `${app}: someone tried to sign up with your address / 登録の操作がありました`,
    [
      `Someone tried to create an account on ${app} with this address. You already have one, so nothing was changed.`,
      "If it was not you, ignore this mail.",
      "If it was you and you forgot your master password, use your recovery code on the sign-in screen (\"Forgot your master password?\").",
      "",
      `${app} で、このメールアドレスで登録の操作がありました。すでにアカウントがあるため、何も変わっていません。`,
      "心当たりが無ければ、このメールは無視してください。",
      "マスターパスワードを忘れた場合は、サインインの画面の「Forgot your master password?」から回復コードでお入りください。",
      "",
    ].join("\n"),
  );
}

async function findByToken(env: Env, token: string | undefined) {
  if (!token || token.length > 64 || !/^[A-Za-z0-9_-]+$/.test(token)) return null;
  const r = await env.DB.prepare("SELECT id, email_sent_at AS s FROM account WHERE email_token_hash = ? AND email_verified_at IS NULL")
    .bind(await sha256Hex(utf8(token)))
    .first<{ id: string; s: number | null }>();
  return r && r.s && Date.now() - r.s <= EMAIL_LINK_MS ? r : null;
}

const expired = () =>
  page(
    "Link expired",
    "<h1>This link has expired or was already used</h1>" +
      msg(
        "On the vault's sign-in screen, choose \"Send the confirmation link again\".",
        "リンクの期限が切れたか、使用済みです。保管庫のサインインの画面の「Send the confirmation link again」から送り直してください。",
      ),
  );

// ---------- unproven accounts ----------

/** Removes accounts that never proved their address (daily cron). Returns how many. */
export async function purgeUnverified(db: D1Database, now = Date.now(), limit = 50): Promise<number> {
  const { results } = await db
    .prepare("SELECT id FROM account WHERE email_verified_at IS NULL AND created_at < ? ORDER BY created_at LIMIT ?")
    .bind(now - UNVERIFIED_TTL_MS, limit)
    .all<{ id: string }>();
  let n = 0;
  for (const { id } of results) {
    try {
      await db.batch(removeUnverifiedStatements(db, id, now));
      n++;
    } catch (err) {
      console.error("purge of unverified account failed", id, err);
    }
  }
  return n;
}

/**
 * Such an account could not share, make aliases, domains, plans or emergency
 * grants (http.ts needsVerified); it holds its personal vault, items and
 * sign-in rows. The account row goes last and only if still unproven.
 */
function removeUnverifiedStatements(db: D1Database, id: string, now: number): D1PreparedStatement[] {
  // every statement checks the account is still unproven: a confirmation that lands meanwhile wins
  const still = "EXISTS (SELECT 1 FROM account WHERE id = ?1 AND email_verified_at IS NULL)";
  const by = (sql: string) => db.prepare(sql).bind(id);
  return [
    // the personal vault has the account's id
    by(`DELETE FROM item WHERE vault_id = ?1 AND ${still}`),
    by(`DELETE FROM vault_member WHERE vault_id = ?1 AND ${still}`),
    by(`DELETE FROM vault WHERE id = ?1 AND ${still}`),
    by(`DELETE FROM vault_member WHERE account_id = ?1 AND ${still}`),
    by(`DELETE FROM emergency_access WHERE (grantor_id = ?1 OR grantee_id = ?1) AND ${still}`),
    ...["session", "passkey", "mcp_token", "mcp_oauth_token", "mcp_code", "webauthn_challenge", "security_key", "login_pending"].map((t) =>
      by(`DELETE FROM ${t} WHERE account_id = ?1 AND ${still}`),
    ),
    // audit rows stay without the account id and the address (the chained log keeps its order)
    by(`UPDATE audit SET account_id = NULL, ip = NULL WHERE account_id = ?1 AND ${still}`),
    by("UPDATE invite SET used_by = NULL WHERE used_by = ?1 AND " + still),
    // payment rows (#1449): a crypto invoice has no foreign key, so it is detached by hand; the tables with one
    // (plan_payment, domain_purchase, store_sub) become account_id NULL with the account row (ON DELETE SET NULL)
    by(`UPDATE crypto_invoice SET account_id = NULL, status = CASE WHEN status = 'open' THEN 'expired' WHEN status = 'paid' AND applied_at IS NULL THEN 'late' ELSE status END WHERE account_id = ?1 AND ${still}`),
    db.prepare(`INSERT INTO audit (account_id, at, kind, ip) SELECT NULL, ?2, 'unverified_removed', NULL WHERE ${still}`).bind(id, now),
    by("DELETE FROM account WHERE id = ?1 AND email_verified_at IS NULL"),
  ];
}

// ---------- routes ----------

export function emailRoutes(app: Hono<App>) {
  app.post("/api/account/email/resend", requireSession, async (c) => {
    const r = await sendEmailLink(c, c.get("session").accountId);
    if (r === "off") return c.json({ error: "not found" }, 404);
    if (r === "wait" || r === "limit") return c.json({ error: "too many requests" }, 429);
    if (r === "failed") return c.json({ error: "could not send" }, 502);
    return c.json({ link: r });
  });

  // 監査 T-08 (#1547): a new link from the sign-in screen, before any sign-in (an unproven address cannot sign in).
  // The answer is the same whether the address has an account, is proven already or not: 202 and nothing else.
  // The link goes only to the address itself, so this tells the caller nothing and gives nothing away.
  app.post("/api/email/resend", async (c) => {
    const cfg = c.get("cfg");
    if (!cfg.verifyEmail) return c.json({ error: "not found" }, 404);
    if (await overLimit(c, `emailresend:${ipOf(c)}`, EMAIL_MAX_PER_WINDOW * 2)) return c.json({ error: "too many requests" }, 429);
    const email = normEmail((await json(c))?.email);
    if (!email) return c.json({ error: "invalid request" }, 400);
    const row = await c.env.DB.prepare("SELECT id FROM account WHERE email = ? AND email_verified_at IS NULL AND service_owner IS NULL")
      .bind(email)
      .first<{ id: string }>();
    // the one-minute wait and the per-account limit apply as usual, silently
    if (row) await sendEmailLink(c, row.id);
    return c.json({ ok: true }, 202);
  });

  app.get(TURNSTILE_PATH, (c) => {
    const cfg = loadConfig(c.env);
    if (!cfg.turnstile || cfg.signup !== "open") return c.text("not found", 404);
    // with TURNSTILE_ORIGIN the check is served there only, never on the vault's origin (MASVS-PLATFORM-2)
    if (cfg.turnstile.origin && new URL(c.req.url).origin !== cfg.turnstile.origin) return c.text("not found", 404);
    const nonce = toB64url(randomToken()).slice(0, 22);
    const res = c.html(turnstilePage(cfg.turnstile.siteKey, nonce, cfg.turnstile.origin ? turnstileParent(c.env) : ""));
    res.headers.set("x-cap-nonce", nonce);
    return res;
  });

  app.get(EMAIL_PATH, async (c) => {
    const cfg = loadConfig(c.env);
    const t = c.req.query("t");
    const ok = cfg.verifyEmail ? await findByToken(c.env, t) : null;
    if (!ok) return c.html(expired(), 404);
    return c.html(
      page(
        "Confirm email",
        `<h1>${escHtml(cfg.appName)}</h1>` +
          msg("Press the button to confirm your email address.", "ボタンを押すと、メールアドレスの確認が済みます。") +
          `<form method="post" action="${EMAIL_PATH}"><input type="hidden" name="t" value="${escHtml(t ?? "")}"><button type="submit">Confirm / 確認する</button></form>`,
      ),
      200,
      // #3365: the page with the POST form says same-origin, else the browser sends the form with "Origin: null"
      { "Referrer-Policy": "same-origin" },
    );
  });

  app.post(EMAIL_PATH, async (c) => {
    const cfg = loadConfig(c.env);
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const t = typeof form["t"] === "string" ? (form["t"] as string) : undefined;
    const row = cfg.verifyEmail ? await findByToken(c.env, t) : null;
    if (!row) return c.html(expired(), 404);
    await c.env.DB.prepare(
      "UPDATE account SET email_verified_at = ?, email_token_hash = NULL WHERE id = ? AND email_token_hash IS NOT NULL AND email_verified_at IS NULL",
    )
      .bind(Date.now(), row.id)
      .run();
    await audit(c, row.id, "email_verified");
    return c.html(
      page("Confirmed", "<h1>Confirmed</h1>" + msg("Your email address is confirmed. You can close this page.", "メールアドレスを確認しました。このページは閉じてかまいません。")),
    );
  });
}
