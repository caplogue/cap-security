// Proving the alias destination is the user's own inbox (v0.27, relay mode only).
//
// A relay delivers to any address, so without this check anyone could point
// aliases at a stranger's inbox and send them mail from our sender. Setting a
// destination mails a one-time link there; the link opens a page with a button
// (a plain form POST, so a mail scanner that follows links does not confirm it).
// Only the hash of the token is stored; a link lives 24 hours, and changing the
// destination drops both the proof and any pending link.
import { type Hono } from "hono";
import { toB64url, utf8 } from "@cap/core/encoding";
import { loadConfig, type Config, type Env } from "./config.ts";
import { type App, audit, type C, overLimit } from "./http.ts";
import { sendPlain } from "./relay.ts";
import { randomToken, sha256Hex } from "./util.ts";

export const DEST_LINK_MS = 24 * 3600_000;
/** One mail per this long per account (the resend button too). */
export const DEST_RESEND_MS = 60_000;
/** Links mailed per account per rate window (http.ts overLimit). */
export const DEST_MAX_PER_WINDOW = 5;
export const VERIFY_PATH = "/verify-destination";
/** The page's own policy: a form posting to this origin, nothing else. */
export const CSP_VERIFY = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const originOf = (cfg: Config, requestUrl: string) => new URL(cfg.publicOrigin || requestUrl).origin;

export type SendResult = "sent" | "wait" | "limit" | "off" | "none" | "verified" | "failed";

/**
 * Mails a fresh link to the account's destination. `force` = the destination was
 * just changed (the 60-second wait does not apply to a new address).
 */
export async function sendDestLink(c: C, accountId: string, force = false): Promise<SendResult> {
  const cfg = c.get("cfg");
  if (!cfg.relay) return "off";
  const row = await c.env.DB.prepare(
    "SELECT alias_destination AS d, alias_destination_verified_at AS v, alias_dest_sent_at AS s FROM account WHERE id = ?",
  )
    .bind(accountId)
    .first<{ d: string | null; v: number | null; s: number | null }>();
  if (!row?.d) return "none";
  if (row.v) return "verified";
  const now = Date.now();
  if (!force && row.s && now - row.s < DEST_RESEND_MS) return "wait";
  if (await overLimit(c, `destlink:${accountId}`, DEST_MAX_PER_WINDOW)) return "limit";
  const token = toB64url(randomToken());
  await c.env.DB.prepare("UPDATE account SET alias_dest_token_hash = ?, alias_dest_sent_at = ? WHERE id = ?")
    .bind(await sha256Hex(utf8(token)), now, accountId)
    .run();
  const link = `${originOf(cfg, c.req.url)}${VERIFY_PATH}?t=${token}`;
  const app = cfg.appName;
  try {
    await sendPlain(c.env, cfg.relay, app, {
      to: row.d,
      subject: `${app}: confirm this address for your aliases / 別名メールの転送先の確認`,
      text: [
        `Someone (hopefully you) asked ${app} to deliver alias mail to this address.`,
        "Open the link below and press the button to confirm. It works for 24 hours.",
        "If it was not you, ignore this mail: nothing will be delivered here.",
        "",
        `${app} で、このアドレスを別名メールの転送先にする設定がされました。`,
        "下のリンクを開き、ボタンを押すと確認が済みます（24 時間有効）。",
        "心当たりがなければ、このメールは無視してください。ここには何も届きません。",
        "",
        link,
        "",
      ].join("\n"),
    });
  } catch (err) {
    console.error("destination link failed", err);
    return "failed";
  }
  await audit(c, accountId, "alias_destination_link");
  return "sent";
}

/** Text for HTML content or a quoted attribute (ASVS V1.2.1): & < > " ' become character references. */
const HTML_REF: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const escHtml = (s: string) => s.replace(/[&<>"']/g, (ch) => HTML_REF[ch]!);

export const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
  `<meta name="robots" content="noindex"><title>${escHtml(title)}</title><style>` +
  "body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#111}" +
  "h1{font-size:1.3rem}button{font:inherit;padding:.6rem 1.2rem;border:0;border-radius:.4rem;background:#111;color:#fff;cursor:pointer}" +
  ".ja{color:#444}</style></head><body>" +
  body +
  "</body></html>";

export const msg = (en: string, ja: string) => `<p>${en}</p><p class="ja" lang="ja">${ja}</p>`;

async function findByToken(env: Env, token: string | undefined) {
  if (!token || token.length > 64 || !/^[A-Za-z0-9_-]+$/.test(token)) return null;
  const r = await env.DB.prepare("SELECT id, alias_dest_sent_at AS s FROM account WHERE alias_dest_token_hash = ?")
    .bind(await sha256Hex(utf8(token)))
    .first<{ id: string; s: number | null }>();
  return r && r.s && Date.now() - r.s <= DEST_LINK_MS ? r : null;
}

export function destRoutes(app: Hono<App>) {
  app.get(VERIFY_PATH, async (c) => {
    const cfg = loadConfig(c.env);
    const t = c.req.query("t");
    const ok = cfg.relay ? await findByToken(c.env, t) : null;
    if (!ok)
      return c.html(
        page("Link expired", "<h1>This link has expired or was already used</h1>" + msg(
          "Open the vault and send a new link from the alias settings.",
          "リンクの期限が切れたか、使用済みです。保管庫の別名メールの設定から送り直してください。",
        )),
        404,
      );
    return c.html(
      page(
        "Confirm address",
        `<h1>${escHtml(cfg.appName)}</h1>` +
          msg("Press the button to receive alias mail at this address.", "ボタンを押すと、このアドレスで別名メールあてのメールを受け取れるようになります。") +
          `<form method="post" action="${VERIFY_PATH}"><input type="hidden" name="t" value="${escHtml(t ?? "")}"><button type="submit">Confirm / 確認する</button></form>`,
      ),
      200,
      // #3365: the page with the POST form says same-origin, else the browser sends the form with "Origin: null"
      { "Referrer-Policy": "same-origin" },
    );
  });

  app.post(VERIFY_PATH, async (c) => {
    const cfg = loadConfig(c.env);
    const form = await c.req.parseBody().catch(() => ({}) as Record<string, unknown>);
    const t = typeof form["t"] === "string" ? (form["t"] as string) : undefined;
    const row = cfg.relay ? await findByToken(c.env, t) : null;
    if (!row)
      return c.html(
        page("Link expired", "<h1>This link has expired or was already used</h1>" + msg(
          "Open the vault and send a new link from the alias settings.",
          "リンクの期限が切れたか、使用済みです。保管庫の別名メールの設定から送り直してください。",
        )),
        404,
      );
    await c.env.DB.prepare(
      "UPDATE account SET alias_destination_verified_at = ?, alias_dest_token_hash = NULL WHERE id = ? AND alias_dest_token_hash IS NOT NULL",
    )
      .bind(Date.now(), row.id)
      .run();
    await audit(c, row.id, "alias_destination_verified");
    return c.html(
      page("Confirmed", "<h1>Confirmed</h1>" + msg("Alias mail will now be delivered to this address.", "確認しました。別名メールあてのメールがこのアドレスに届くようになります。")),
    );
  });
}
