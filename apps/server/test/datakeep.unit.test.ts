// Invite codes and support requests are removed on a schedule (ASVS V14.2.7・#1492).
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { POLICY } from "../src/config.ts";
import { INVITE_KEEP_MS, SUPPORT_KEEP_MS, dataRetention } from "../src/datakeep.ts";

function d1() {
  const raw = new DatabaseSync(":memory:");
  // The real tables, from the migrations that made them.
  raw.exec(readFileSync(new URL("../migrations/0002_invites.sql", import.meta.url), "utf8"));
  raw.exec(readFileSync(new URL("../migrations/0021_support.sql", import.meta.url), "utf8"));
  const stmt = (q: string, args: unknown[] = []): unknown => ({
    bind: (...a: unknown[]) => stmt(q, a),
    run: async () => ({ meta: { changes: Number(raw.prepare(q).run(...(args as never[])).changes) } }),
  });
  const db = {
    prepare: (q: string) => stmt(q),
    batch: async (s: { run: () => Promise<unknown> }[]) => {
      const out = [];
      for (const x of s) out.push(await x.run());
      return out;
    },
  } as unknown as D1Database;
  return { db, raw };
}
const ids = (raw: DatabaseSync, t: string) => raw.prepare(`SELECT id FROM ${t} ORDER BY id`).all().map((r) => (r as { id: string }).id);

describe("dataRetention", () => {
  const now = Date.UTC(2028, 0, 1);
  const DAY = 864e5;

  it("removes invite codes 90 days after they were used or expired, never a usable one", async () => {
    const { db, raw } = d1();
    const ins = raw.prepare("INSERT INTO invite (id, code_hash, created_at, expires_at, used_at, used_by) VALUES (?, ?, ?, ?, ?, ?)");
    const gone = now - INVITE_KEEP_MS - DAY;
    const recent = now - INVITE_KEEP_MS + DAY;
    ins.run("used-old", "h1", gone - DAY, gone + 30 * DAY, gone, "acc");
    ins.run("used-recent", "h2", recent - DAY, null, recent, "acc");
    ins.run("expired-old", "h3", gone - DAY, gone, null, null);
    ins.run("expired-recent", "h4", recent - DAY, recent, null, null);
    ins.run("unused-valid", "h5", now - DAY, now + 6 * DAY, null, null);
    // stored before V6.4.1 without expires_at: lapses inviteMaxTtlSeconds after creation
    ins.run("legacy-old", "h6", gone - POLICY.inviteMaxTtlSeconds * 1000, null, null, null);
    ins.run("legacy-recent", "h7", now - POLICY.inviteMaxTtlSeconds * 1000, null, null, null);
    const r = await dataRetention(db, now);
    expect(r.invite).toBe(3);
    expect(ids(raw, "invite")).toEqual(["expired-recent", "legacy-recent", "unused-valid", "used-recent"]);
  });

  it("removes finished support requests and their messages 396 days after the last message, never an open one", async () => {
    const { db, raw } = d1();
    const t = raw.prepare("INSERT INTO support_ticket (id, account_id, subject, status, created_at, updated_at) VALUES (?, 'acc', 's', ?, ?, ?)");
    const m = raw.prepare("INSERT INTO support_msg (id, ticket_id, account_id, author, body, created_at) VALUES (?, ?, 'acc', 'user', 'b', ?)");
    const old = now - SUPPORT_KEEP_MS - DAY;
    const young = now - SUPPORT_KEEP_MS + DAY;
    t.run("closed-old", "closed", old, old);
    t.run("answered-old", "answered", old, old);
    t.run("open-old", "open", old, old); // waiting for the operator: kept
    t.run("closed-young", "closed", old, young);
    for (const id of ["closed-old", "answered-old", "open-old", "closed-young"]) m.run(`m-${id}`, id, old);
    const r = await dataRetention(db, now);
    expect(r).toMatchObject({ support_ticket: 2, support_msg: 2 });
    expect(ids(raw, "support_ticket")).toEqual(["closed-young", "open-old"]);
    expect(ids(raw, "support_msg")).toEqual(["m-closed-young", "m-open-old"]);
  });

  it("is wired into the daily cron", () => {
    const src = readFileSync(new URL("../src/index.ts", import.meta.url), "utf8");
    expect(src).toMatch(/dataRetention\(env\.DB, now\)/);
  });
});
