// ---------- company sign-in (OpenID Connect) ----------
//
// /api/sso/start sends the browser to the company's identity provider; /api/sso/callback
// checks what comes back (src/sso.ts) and hands out a short, single-use ticket in the
// URL fragment (never sent to a server, kept out of logs). The ticket is then spent by
// /api/login or /api/register for the same email. It is not a session by itself.

import { type Hono } from "hono";
import { toB64url, utf8 } from "@cap/core/encoding";
import { POLICY } from "../config.ts";
import { finishFlow, SsoError, startFlow } from "../sso.ts";
import { normEmail, randomToken, sha256Hex } from "../util.ts";
import { type App, audit, type C, inviteCodeOf, ipOf, json, overLimit } from "../http.ts";

/** A ticket has the same shape as an invite code: 32 random bytes, base64url. */
export const ssoTicketOf = inviteCodeOf;

/** PUBLIC_ORIGIN when set (it must match what the identity provider has registered), else the request's own origin. */
const callbackUrl = (c: C) => new URL("/api/sso/callback", c.get("cfg").publicOrigin || c.req.url).toString();
const back = (c: C, frag: string) => c.redirect(`/#${frag}`, 302);

/**
 * ASVS V10.1.2・V10.2.1 (#1479): the state is bound to the browser that started the flow. /api/sso/start puts
 * the state's hash in a cookie (HttpOnly, SameSite=Lax so the provider's redirect back carries it, 10 minutes,
 * path /api/sso/); /api/sso/callback refuses a state that is not the one in the cookie, so a callback URL made
 * in someone else's browser (login CSRF) does not sign this browser in. Over https the cookie is __Host- and
 * Secure; over plain http (a self-hosted test box) the same cookie without them, or browsers would drop it.
 */
const isHttps = (c: C) => new URL(c.req.url).protocol === "https:";
const flowCookie = (c: C) => (isHttps(c) ? "__Host-cap_sso" : "cap_sso");
const flowCookieAttrs = (c: C, maxAge: number) =>
  `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${isHttps(c) ? "; Secure" : ""}`;
function cookieOf(c: C, name: string): string | null {
  for (const part of (c.req.header("cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/**
 * A ticket is spent once by a sign-up (used_by "register:<account>") and then may be spent once
 * more by the first sign-in of that same account (used_by "login:<account>"), so a new member is
 * not sent to the identity provider twice in a row. Otherwise it is single use.
 */
const SPENDABLE = `ticket_hash = ?1 AND email = ?2 AND created_at > ?3
  AND (used_at IS NULL OR used_by = 'register:' || (SELECT id FROM account WHERE email = ?2))`;

/** Can this ticket still sign in this email? (Looks only; does not spend it.) */
export async function ticketValid(c: C, ticket: string, email: string, now: number): Promise<boolean> {
  const r = await c.env.DB.prepare(`SELECT 1 AS x FROM sso_ticket WHERE ${SPENDABLE}`)
    .bind(await sha256Hex(utf8(ticket)), email, now - POLICY.ssoTicketMs)
    .first();
  return !!r;
}

/** Spends the ticket for a sign-in of accountId; only one request can. The caller checks meta.changes === 1. */
export async function claimTicket(c: C, ticket: string, email: string, accountId: string, now: number) {
  return c.env.DB.prepare(`UPDATE sso_ticket SET used_at = ?4, used_by = ?5 WHERE ${SPENDABLE}`).bind(
    await sha256Hex(utf8(ticket)),
    email,
    now - POLICY.ssoTicketMs,
    now,
    `login:${accountId}`,
  );
}

/** Spends an unused ticket for the sign-up that creates accountId (in the same batch as the insert). */
export async function claimTicketForSignup(c: C, ticket: string, email: string, accountId: string, now: number) {
  return c.env.DB.prepare(
    `UPDATE sso_ticket SET used_at = ?1, used_by = ?2
     WHERE ticket_hash = ?3 AND email = ?4 AND used_at IS NULL AND created_at > ?5`,
  ).bind(now, `register:${accountId}`, await sha256Hex(utf8(ticket)), email, now - POLICY.ssoTicketMs);
}

export function ssoRoutes(app: Hono<App>) {
  app.get("/api/sso/start", async (c) => {
    const sso = c.get("cfg").sso;
    if (!sso) return c.json({ error: "not found" }, 404);
    if (await overLimit(c, `sso:${ipOf(c)}`, POLICY.ssoStartMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const mode = c.req.query("mode") === "code" ? "code" : "web";
    const now = Date.now();
    let flow: Awaited<ReturnType<typeof startFlow>>;
    try {
      flow = await startFlow(sso, callbackUrl(c));
    } catch (e) {
      if (!(e instanceof SsoError)) throw e;
      console.error(`sso: ${e.message}`);
      return back(c, "sso-error=provider");
    }
    const stateHash = await sha256Hex(utf8(flow.state));
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM sso_flow WHERE created_at < ?").bind(now - POLICY.ssoFlowMs),
      c.env.DB.prepare("INSERT INTO sso_flow (state_hash, nonce, verifier, mode, created_at) VALUES (?, ?, ?, ?, ?)").bind(
        stateHash,
        flow.nonce,
        flow.verifier,
        mode,
        now,
      ),
    ]);
    c.header("Set-Cookie", `${flowCookie(c)}=${stateHash}; ${flowCookieAttrs(c, Math.floor(POLICY.ssoFlowMs / 1000))}`);
    return c.redirect(flow.url, 302);
  });

  app.get("/api/sso/callback", async (c) => {
    const sso = c.get("cfg").sso;
    if (!sso) return c.json({ error: "not found" }, 404);
    const state = c.req.query("state") ?? "";
    const code = c.req.query("code") ?? "";
    const now = Date.now();
    // whatever happens next, this browser's flow cookie is spent
    c.header("Set-Cookie", `${flowCookie(c)}=; ${flowCookieAttrs(c, 0)}`);
    const stateHash = state ? await sha256Hex(utf8(state)) : "";
    // a state this browser did not start (no cookie, or another flow's) is refused before the flow is looked up
    if (!stateHash || cookieOf(c, flowCookie(c)) !== stateHash) {
      if (state) await audit(c, null, "sso_state_mismatch");
      return back(c, "sso-error=expired");
    }
    // the flow is used once, whatever happens next
    const flow = await c.env.DB.prepare("DELETE FROM sso_flow WHERE state_hash = ? RETURNING nonce, verifier, mode, created_at")
      .bind(stateHash)
      .first<{ nonce: string; verifier: string; mode: string; created_at: number }>();
    if (!flow || now - flow.created_at > POLICY.ssoFlowMs) return back(c, "sso-error=expired");
    if (c.req.query("error") || !code) return back(c, "sso-error=denied");
    let email: string;
    try {
      email = await finishFlow(sso, callbackUrl(c), code, flow.nonce, flow.verifier);
    } catch (e) {
      if (!(e instanceof SsoError)) throw e;
      console.error(`sso: ${e.message}`);
      await audit(c, null, "sso_fail");
      return back(c, "sso-error=provider");
    }
    const ticket = toB64url(randomToken());
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM sso_ticket WHERE created_at < ?").bind(now - 864e5),
      c.env.DB.prepare("INSERT INTO sso_ticket (ticket_hash, email, created_at) VALUES (?, ?, ?)").bind(await sha256Hex(utf8(ticket)), email, now),
    ]);
    const acct = await c.env.DB.prepare("SELECT id FROM account WHERE email = ?").bind(email).first<{ id: string }>();
    await audit(c, acct?.id ?? null, "sso_ok");
    return back(c, `${flow.mode === "code" ? "sso-code" : "sso"}=${ticket}`);
  });

  /** Which email a ticket is for, so the client can fill the form. Does not spend it. */
  app.post("/api/sso/ticket", async (c) => {
    if (!c.get("cfg").sso) return c.json({ error: "not found" }, 404);
    if (await overLimit(c, `sso:${ipOf(c)}`, POLICY.ssoStartMaxPerIp)) return c.json({ error: "too many requests" }, 429);
    const ticket = ssoTicketOf((await json(c))?.ticket);
    if (!ticket) return c.json({ error: "invalid ticket" }, 400);
    const r = await c.env.DB.prepare("SELECT email FROM sso_ticket WHERE ticket_hash = ? AND used_at IS NULL AND created_at > ?")
      .bind(await sha256Hex(utf8(ticket)), Date.now() - POLICY.ssoTicketMs)
      .first<{ email: string }>();
    return r ? c.json({ email: normEmail(r.email) }) : c.json({ error: "invalid ticket" }, 400);
  });
}
