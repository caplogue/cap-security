// ---------- file attachments (v0.13; src/attachments.ts) ----------
// Ciphertext only: the key, name and type are in the encrypted item body.

import { type Hono } from "hono";
import { ID_RE } from "@cap/core/encoding";
import { type AttachmentRow, checkAdd as checkAttachmentAdd, objectKey, removeRows as removeAttachments, reserve as reserveAttachment } from "../attachments.ts";
import { type App, audit, type C, filesOff, idParam, overLimit, requireSession } from "../http.ts";
import { vaultAccess } from "./vaults.ts";


/** The attachment `:id` of the vault in ?vault=, when the caller may read (or write) that vault. */
async function attachmentIn(c: C, write: boolean): Promise<{ row: AttachmentRow } | { res: Response }> {
  const id = idParam(c);
  if (!id) return { res: c.json({ error: "invalid id" }, 400) };
  const v = await vaultAccess(c, write);
  if ("res" in v) return v;
  const row = await c.env.DB.prepare("SELECT * FROM attachment WHERE id = ? AND vault_id = ?").bind(id, v.vaultId).first<AttachmentRow>();
  return row ? { row } : { res: c.json({ error: "attachment not found" }, 404) };
}

export function attachmentRoutes(app: Hono<App>) {
  app.put("/api/attachments/:id", requireSession, async (c) => {
    const off = filesOff(c);
    if (off) return off;
    const s = c.get("session");
    const id = idParam(c);
    const itemId = c.req.query("item") ?? "";
    if (!id || !ID_RE.test(itemId)) return c.json({ error: "invalid id" }, 400);
    const lenRaw = c.req.header("content-length") ?? "";
    if (!/^\d{1,15}$/.test(lenRaw)) return c.json({ error: "content-length required" }, 411);
    const size = Number(lenRaw);
    // version + nonce + tag: anything shorter cannot be one of our ciphertexts.
    if (size < 29 || !c.req.raw.body) return c.json({ error: "invalid request" }, 400);
    const v = await vaultAccess(c, true);
    if ("res" in v) return v.res;
    const cfg = c.get("cfg");
    const accept = c.req.header("x-cap-accept-charge") === "1";
    const no = await checkAttachmentAdd(c.env.DB, cfg, s.accountId, size, accept);
    if (no) return c.json(no.body, no.status);
    if (await overLimit(c, `attach:${s.accountId}`, 120)) return c.json({ error: "too many requests" }, 429);
    // Reserve the id first (a second upload under the same id gets 409, not an overwrite);
    // the count and the insert are one statement, so uploads at once cannot pass the limit.
    const held = await reserveAttachment(c.env.DB, cfg, { id, vault_id: v.vaultId, item_id: itemId, account_id: s.accountId, size }, accept);
    if (held) return c.json(held.body, held.status);
    try {
      const obj = await c.env.FILES!.put(objectKey(id), c.req.raw.body, { httpMetadata: { contentType: "application/octet-stream" } });
      if (!obj || obj.size !== size) throw new Error("size mismatch");
    } catch (e) {
      await removeAttachments(c.env.DB, c.env.FILES!, [id]);
      console.error("attachment upload", e);
      return c.json({ error: "upload failed" }, 400);
    }
    await audit(c, s.accountId, "attachment_put"); // no ids: the audit log must not say which items change
    return c.json({ id, size }, 201);
  });

  app.get("/api/attachments/:id", requireSession, async (c) => {
    const off = filesOff(c);
    if (off) return off;
    const a = await attachmentIn(c, false);
    if ("res" in a) return a.res;
    const obj = await c.env.FILES!.get(objectKey(a.row.id));
    if (!obj) return c.json({ error: "attachment not found" }, 404);
    // ASVS V5.4.1 (#1466): always a download, never shown inline; the name is our internal id only (the real one is encrypted).
    return new Response(obj.body, {
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(obj.size),
        "content-disposition": `attachment; filename="${a.row.id}.bin"`,
      },
    });
  });

  app.delete("/api/attachments/:id", requireSession, async (c) => {
    const off = filesOff(c);
    if (off) return off;
    const a = await attachmentIn(c, true);
    if ("res" in a) return a.res;
    await removeAttachments(c.env.DB, c.env.FILES!, [a.row.id]);
    await audit(c, c.get("session").accountId, "attachment_delete");
    return c.json({ ok: true });
  });
}
