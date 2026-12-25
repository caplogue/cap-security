// Two-person approval of high-value admin calls (#1639, ASVS V2.3.5, SEC-003-isms/06-access.md 2.4).
//
// Off unless ADMIN_TWO_PERSON=1. On, a high-value call (TWO_PERSON_OPS) without an approval is put in
// admin_approval and answered 403 {error:"approval required", approval_id}. Another admin key — a different
// name — approves it with POST /api/admin/approvals/:id/approve (the same name is 403). The caller then sends the
// same call again with the header X-Admin-Approval: <id>; it runs once. A request lapses after 24 hours.
//
// Exception: an ADMIN_TOKENS key whose name starts with "test-" (the production tests' cleanup) may delete an
// account made within the last 24 hours without approval. Each such delete is in the audit log
// (admin_two_person_test_skip, then admin_account_delete). The other operations need approval for test keys too.
import { type Hono } from "hono";
import { toB64url } from "@cap/core/encoding";
import { type App, type C, audit, requireAdmin } from "./http.ts";
import type { AdminScope } from "./config.ts";
import { randomToken } from "./util.ts";

export const TWO_PERSON_OPS = {
  account_delete: "accounts",
  review_plan: "pro",
  pro_site_add: "pro",
  pro_site_accept: "pro",
  pro_site_recover: "pro",
  backup_run: "pro",
} as const satisfies Record<string, AdminScope>;
export type TwoPersonOp = keyof typeof TWO_PERSON_OPS;

export const APPROVAL_TTL_MS = 24 * 3600_000;
/** Test keys may delete accounts this young without approval. */
export const TEST_ACCOUNT_AGE_MS = 24 * 3600_000;
export const TEST_KEY_PREFIX = "test-";

const on = (c: C) =>
  (c.get("cfg").raw as { ADMIN_TWO_PERSON?: string }).ADMIN_TWO_PERSON === "1";

/**
 * Runs `run` when two-person approval is off, when the call carries an approved request for this very
 * operation and target made by the same key, or (account_delete only) when a test key deletes a young account.
 * Otherwise queues a request and answers 403.
 */
export async function twoPerson(
  c: C,
  op: TwoPersonOp,
  target: string,
  run: () => Promise<Response>,
): Promise<Response> {
  if (!on(c)) return run();
  const me = c.get("admin")?.name ?? "";
  const db = c.env.DB;
  const now = Date.now();
  const given = c.req.header("x-admin-approval") ?? "";
  if (given === "") {
    if (op === "account_delete" && me.startsWith(TEST_KEY_PREFIX)) {
      const acc = await db
        .prepare("SELECT created_at FROM account WHERE id = ?")
        .bind(target)
        .first<{ created_at: number }>();
      if (acc && now - acc.created_at <= TEST_ACCOUNT_AGE_MS) {
        await audit(c, null, "admin_two_person_test_skip");
        return run();
      }
    }
    const id = toB64url(randomToken());
    await db
      .prepare(
        "INSERT INTO admin_approval (id, op, target, requested_by, created_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')",
      )
      .bind(id, op, target, me, now, now + APPROVAL_TTL_MS)
      .run();
    await audit(c, null, "admin_approval_request");
    return c.json(
      {
        error: "approval required",
        approval_id: id,
        op,
        expires_at: now + APPROVAL_TTL_MS,
        approve: `POST /api/admin/approvals/${id}/approve (another admin key)`,
      },
      403,
    );
  }
  const row = await db
    .prepare(
      "SELECT op, target, requested_by, expires_at, status FROM admin_approval WHERE id = ?",
    )
    .bind(given.slice(0, 64))
    .first<Row>();
  if (!row || row.op !== op || row.target !== target || row.requested_by !== me)
    return c.json({ error: "approval does not match this call" }, 403);
  if (row.expires_at <= now) return c.json({ error: "approval expired" }, 403);
  if (row.status !== "approved")
    return c.json(
      {
        error:
          row.status === "used" ? "approval already used" : "not approved yet",
      },
      403,
    );
  const used = await db
    .prepare(
      "UPDATE admin_approval SET status = 'used' WHERE id = ? AND status = 'approved' AND expires_at > ?",
    )
    .bind(given, now)
    .run();
  if (!used.meta.changes)
    return c.json({ error: "approval already used" }, 403);
  await audit(c, null, "admin_approval_use");
  return run();
}

interface Row {
  op: TwoPersonOp;
  target: string;
  requested_by: string;
  expires_at: number;
  status: string;
}

export function approvalRoutes(app: Hono<App>) {
  // The requests still open (the approver looks here first). Any admin key.
  app.get("/api/admin/approvals", requireAdmin("any"), async (c) => {
    const { results } = await c.env.DB.prepare(
      "SELECT id, op, target, requested_by, created_at, expires_at, status, approved_by FROM admin_approval WHERE status <> 'used' AND expires_at > ? ORDER BY created_at DESC LIMIT 100",
    )
      .bind(Date.now())
      .all();
    return c.json({ approvals: results, on: on(c) });
  });
  app.post(
    "/api/admin/approvals/:id/approve",
    requireAdmin("any"),
    async (c) => {
      const id = c.req.param("id") ?? "";
      if (!/^[A-Za-z0-9_-]{20,64}$/.test(id))
        return c.json({ error: "not found" }, 404);
      const admin = c.get("admin");
      const now = Date.now();
      const row = await c.env.DB.prepare(
        "SELECT op, target, requested_by, expires_at, status FROM admin_approval WHERE id = ?",
      )
        .bind(id)
        .first<Row>();
      if (!row) return c.json({ error: "not found" }, 404);
      if (!admin || !admin.scope.includes(TWO_PERSON_OPS[row.op])) {
        await audit(c, null, "admin_scope_denied");
        return c.json({ error: "forbidden" }, 403);
      }
      if (admin.name === row.requested_by) {
        await audit(c, null, "admin_approval_self");
        return c.json(
          { error: "the same key cannot approve its own request" },
          403,
        );
      }
      if (row.expires_at <= now)
        return c.json({ error: "approval expired" }, 403);
      if (row.status !== "pending")
        return c.json({ error: `already ${row.status}` }, 409);
      const r = await c.env.DB.prepare(
        "UPDATE admin_approval SET status = 'approved', approved_by = ?, approved_at = ? WHERE id = ? AND status = 'pending'",
      )
        .bind(admin.name, now, id)
        .run();
      if (!r.meta.changes) return c.json({ error: "already approved" }, 409);
      await audit(c, null, "admin_approval_grant");
      return c.json({
        ok: true,
        op: row.op,
        target: row.target,
        requested_by: row.requested_by,
        approved_by: admin.name,
      });
    },
  );
}
