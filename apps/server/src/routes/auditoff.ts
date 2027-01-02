// ---------- the person's own audit log on or off (#5728, EU CRA Annex I (2)(l)) ----------
// On by default. Off: from then on only the kinds in AUDIT_ALWAYS (src/http.ts) are written for this account;
// sign-ins, reads of the vault, item writes, device and key changes are not. Turning it off or on asks for the
// master password, is itself written to the log (audit_off / audit_on, always kept) and is mailed to the owner.
// What it weakens is said on the screen (apps/web/src/ui/security.ts auditLogSection) and in docs/LOGGING.md.

import { type Hono } from "hono";
import { notifyAccount } from "../notify.ts";
import { b64Bytes } from "../util.ts";
import { type App, audit, json, requireSession, unauthorized } from "../http.ts";
import { needPassword } from "./seckeys.ts";

export function auditOffRoutes(app: Hono<App>) {
  app.get("/api/account/audit-log", requireSession, async (c) => {
    const a = await c.env.DB.prepare("SELECT audit_off FROM account WHERE id = ?").bind(c.get("session").accountId).first<{ audit_off: number }>();
    if (!a) return unauthorized(c);
    return c.json({ on: a.audit_off !== 1 });
  });

  app.post("/api/account/audit-log", requireSession, async (c) => {
    const s = c.get("session");
    const b = await json(c);
    if (typeof b?.on !== "boolean") return c.json({ error: "invalid request" }, 400);
    const bad = await needPassword(c, s.accountId, b64Bytes(b.ak, 32), b.on ? "audit_on" : "audit_off");
    if (bad) return bad;
    await c.env.DB.prepare("UPDATE account SET audit_off = ? WHERE id = ?").bind(b.on ? 0 : 1, s.accountId).run();
    await audit(c, s.accountId, b.on ? "audit_on" : "audit_off");
    await notifyAccount(c, s.accountId, b.on ? "audit_on" : "audit_off");
    return c.json({ on: b.on });
  });
}
