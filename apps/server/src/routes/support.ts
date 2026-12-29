// ---------- the support desk (v0.41) ----------
// A signed-in user writes to the operator from the app and reads the answers there.
// The operator lists and answers requests through the admin API (bearer ADMIN_TOKEN).
// Messages are text the user typed, not vault data; nothing here is encrypted end to end,
// so the app tells people not to paste passwords. When SUPPORT_NOTIFY_URL is set the
// operator is told that a request came in (number only, never the text); when the
// server can send mail, the user is told that an answer is waiting (no text either).

import { type Context, type Hono } from "hono";
import { newId } from "@cap/core/encoding";
import { type Env, POLICY } from "../config.ts";
import { type App, audit, idParam, json, overLimit, requireAdmin, requireSession, tooFast } from "../http.ts";
import { sendNotice } from "../emailcheck.ts";
import { out } from "../outbound.ts";
import { edition } from "../edition.ts";

type Ticket = { id: string; subject: string; status: string; created_at: number; updated_at: number };
type Msg = { id: string; author: string; body: string; created_at: number };

/** Text from the client: control characters out (newlines and tabs stay), trimmed, at most `max` characters. */
export function cleanText(v: unknown, max: number, multiline: boolean): string | null {
  if (typeof v !== "string") return null;
  const keep = /[\n\t]/;
  const text = v.replace(/\r\n?/g, "\n");
  const out = [...(multiline ? text : text.replace(/[\n\t]/g, " "))]
    .filter((ch) => keep.test(ch) || !/[\p{Cc}\p{Cf}]/u.test(ch))
    .join("")
    .trim();
  if (!out || [...out].length > max) return null;
  return multiline ? out : out.replace(/\s+/g, " ");
}

/** Tells the operator that a request is waiting. Never fails the request; never sends the text. */
export async function notifyOperator(env: Env, what: string, ticketId: string): Promise<void> {
  const url = env.SUPPORT_NOTIFY_URL ?? "";
  if (!/^https?:\/\//.test(url)) return;
  const headers: Record<string, string> = { "content-type": "application/json", "user-agent": "Mozilla/5.0 (compatible; CAP SECURITY support)" };
  if (env.SUPPORT_NOTIFY_KEY) headers["x-api-key"] = env.SUPPORT_NOTIFY_KEY;
  try {
    await out("notify")(url, {
      method: "POST",
      headers,
      body: JSON.stringify({ source: "CAP SECURITY support", content: `${what}: request ${ticketId}`, ticket: ticketId }),
    });
  } catch (err) {
    console.error("support notify failed", err);
  }
}

const ticketOf = (c: Context<App>, id: string, accountId: string) =>
  c.env.DB.prepare("SELECT id, subject, status, created_at, updated_at FROM support_ticket WHERE id = ? AND account_id = ?")
    .bind(id, accountId)
    .first<Ticket>();

const messagesOf = async (c: Context<App>, id: string) =>
  (
    await c.env.DB.prepare("SELECT id, author, body, created_at FROM support_msg WHERE ticket_id = ? ORDER BY created_at, id").bind(id).all<Msg>()
  ).results;

export function supportRoutes(app: Hono<App>) {
  // ---- the user ----

  app.get("/api/support", requireSession, async (c) => {
    const { results } = await c.env.DB.prepare(
      "SELECT id, subject, status, created_at, updated_at FROM support_ticket WHERE account_id = ? ORDER BY updated_at DESC LIMIT 200",
    )
      .bind(c.get("session").accountId)
      .all<Ticket>();
    return c.json({ tickets: results });
  });

  app.post("/api/support", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    const subject = cleanText(b?.subject, POLICY.supportSubjectMax, false);
    const body = cleanText(b?.body, POLICY.supportBodyMax, true);
    if (!subject || !body) return c.json({ error: `subject (1-${POLICY.supportSubjectMax}) and body (1-${POLICY.supportBodyMax} characters) required` }, 400);
    // #4442: what it is about (a short key; the edition's form says which, and whether it is required)
    const kindErr = edition.supportCheck?.(c, b) ?? null;
    if (kindErr) return c.json({ error: kindErr }, 400);
    const kind = typeof b?.kind === "string" && /^[a-z]{1,20}$/.test(b.kind) ? b.kind : null;
    if (await tooFast(c, "support", s.accountId)) return c.json({ error: "too fast" }, 429);
    if (await overLimit(c, `support:${s.accountId}`, POLICY.supportMaxPerWindow)) return c.json({ error: "too many requests" }, 429);
    const open = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM support_ticket WHERE account_id = ? AND status <> 'closed'")
      .bind(s.accountId)
      .first<{ n: number }>();
    if ((open?.n ?? 0) >= POLICY.supportMaxOpen) return c.json({ error: "too many open requests" }, 429);
    const id = newId();
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO support_ticket (id, account_id, subject, kind, status, created_at, updated_at) VALUES (?, ?, ?, ?, 'open', ?, ?)").bind(
        id,
        s.accountId,
        subject,
        kind,
        now,
        now,
      ),
      c.env.DB.prepare("INSERT INTO support_msg (id, ticket_id, account_id, author, body, created_at) VALUES (?, ?, ?, 'user', ?, ?)").bind(
        newId(),
        id,
        s.accountId,
        body,
        now,
      ),
    ]);
    await audit(c, s.accountId, "support_open");
    edition.supportSent?.(c, b, s.accountId);
    c.executionCtx.waitUntil(notifyOperator(c.env, "new", id));
    // #3493: the edition's first pass at an answer, if it has one; never blocks or fails the request
    if (edition.supportAnswer) c.executionCtx.waitUntil(edition.supportAnswer(c.env, { ticketId: id, accountId: s.accountId, body: `${subject}\n${body}` }));
    return c.json({ id, subject, status: "open", created_at: now, updated_at: now }, 201);
  });

  app.get("/api/support/:id", requireSession, async (c) => {
    const id = idParam(c);
    const t = id ? await ticketOf(c, id, c.get("session").accountId) : null;
    if (!t) return c.json({ error: "not found" }, 404);
    return c.json({ ticket: t, messages: await messagesOf(c, t.id) });
  });

  // A follow-up from the user reopens the request (it waits for the operator again).
  app.post("/api/support/:id", requireSession, async (c) => {
    const s = c.get("session");
    const id = idParam(c);
    const t = id ? await ticketOf(c, id, s.accountId) : null;
    if (!t) return c.json({ error: "not found" }, 404);
    const body = cleanText((await json(c))?.body, POLICY.supportBodyMax, true);
    if (!body) return c.json({ error: `body (1-${POLICY.supportBodyMax} characters) required` }, 400);
    if (await tooFast(c, "support", s.accountId)) return c.json({ error: "too fast" }, 429);
    if (await overLimit(c, `support:${s.accountId}`, POLICY.supportMaxPerWindow)) return c.json({ error: "too many requests" }, 429);
    const n = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM support_msg WHERE ticket_id = ?").bind(t.id).first<{ n: number }>();
    if ((n?.n ?? 0) >= POLICY.supportMaxMessages) return c.json({ error: "this request is too long: open a new one" }, 409);
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO support_msg (id, ticket_id, account_id, author, body, created_at) VALUES (?, ?, ?, 'user', ?, ?)").bind(
        newId(),
        t.id,
        s.accountId,
        body,
        now,
      ),
      c.env.DB.prepare("UPDATE support_ticket SET status = 'open', updated_at = ? WHERE id = ?").bind(now, t.id),
    ]);
    await audit(c, s.accountId, "support_reply");
    c.executionCtx.waitUntil(notifyOperator(c.env, "reply", t.id));
    return c.json({ ok: true, status: "open" });
  });

  app.post("/api/support/:id/close", requireSession, async (c) => {
    const s = c.get("session");
    const id = idParam(c);
    if (!id) return c.json({ error: "not found" }, 404);
    const res = await c.env.DB.prepare("UPDATE support_ticket SET status = 'closed', updated_at = ? WHERE id = ? AND account_id = ?")
      .bind(Date.now(), id, s.accountId)
      .run();
    if (!res.meta.changes) return c.json({ error: "not found" }, 404);
    await audit(c, s.accountId, "support_close");
    return c.json({ ok: true, status: "closed" });
  });

  // ---- the operator ----

  app.get("/api/admin/support", requireAdmin("support"), async (c) => {
    const st = c.req.query("status") ?? "open";
    if (!["open", "answered", "closed", "all"].includes(st)) return c.json({ error: "status must be open, answered, closed or all" }, 400);
    const { results } = await c.env.DB.prepare(
      `SELECT t.id, t.subject, t.status, t.created_at, t.updated_at, a.email, t.ai_decision
       FROM support_ticket t JOIN account a ON a.id = t.account_id
       ${st === "all" ? "" : "WHERE t.status = ?1"} ORDER BY t.updated_at ${st === "open" ? "ASC" : "DESC"} LIMIT 500`,
    )
      .bind(...(st === "all" ? [] : [st]))
      .all<Ticket & { email: string }>();
    return c.json({ tickets: results });
  });

  app.get("/api/admin/support/:id", requireAdmin("support"), async (c) => {
    const id = idParam(c);
    const t = id
      ? await c.env.DB.prepare(
          "SELECT t.id, t.subject, t.status, t.created_at, t.updated_at, a.email, t.ai_decision, t.ai_draft, t.ai_cites FROM support_ticket t JOIN account a ON a.id = t.account_id WHERE t.id = ?",
        )
          .bind(id)
          .first<Ticket & { email: string }>()
      : null;
    if (!t) return c.json({ error: "not found" }, 404);
    return c.json({ ticket: t, messages: await messagesOf(c, t.id) });
  });

  // The operator's answer. {"body": "...", "close": true} answers and closes in one go.
  app.post("/api/admin/support/:id", requireAdmin("support"), async (c) => {
    const id = idParam(c);
    const t = id
      ? await c.env.DB.prepare("SELECT t.id, t.account_id, a.email FROM support_ticket t JOIN account a ON a.id = t.account_id WHERE t.id = ?")
          .bind(id)
          .first<{ id: string; account_id: string; email: string }>()
      : null;
    if (!t) return c.json({ error: "not found" }, 404);
    const b = await json(c);
    const body = cleanText(b?.body, POLICY.supportBodyMax, true);
    if (!body) return c.json({ error: `body (1-${POLICY.supportBodyMax} characters) required` }, 400);
    const status = b?.close === true ? "closed" : "answered";
    const now = Date.now();
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO support_msg (id, ticket_id, account_id, author, body, created_at) VALUES (?, ?, ?, 'staff', ?, ?)").bind(
        newId(),
        t.id,
        t.account_id,
        body,
        now,
      ),
      c.env.DB.prepare("UPDATE support_ticket SET status = ?, updated_at = ? WHERE id = ?").bind(status, now, t.id),
    ]);
    await audit(c, null, "admin_support_reply");
    const cfg = c.get("cfg");
    const mailed = await sendNotice(
      c.env,
      cfg,
      t.email,
      `${cfg.appName}: an answer to your support request`,
      `There is an answer to your support request.\nSign in to ${cfg.appName} and open Support to read it.\n${cfg.publicOrigin ? `\n${cfg.publicOrigin}\n` : ""}`,
    );
    return c.json({ ok: true, status, mailed });
  });
}
