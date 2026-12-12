// The admin ends sessions (ASVS V7.4.5): DELETE /api/admin/accounts/:id/sessions ends every session
// of one account, DELETE /api/admin/sessions every session of everyone. The account stays and can sign in again.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { CapClient, DEFAULT_KDF, newId } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();

const inviteUrl = inject("inviteUrl");
const adminToken = inject("adminToken");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("invitePersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const admin = (method: string, path: string, token: string | null = adminToken) =>
  fetch(inviteUrl + path, { method, headers: token === null ? {} : { authorization: `Bearer ${token}` } });
const me = (token: string) => fetch(`${inviteUrl}/api/account`, { headers: { authorization: `Bearer ${token}` } }).then((r) => r.status);

const pw = "admin sessions test master password, long enough";

async function account(tag: string) {
  const inv = await admin("POST", "/api/admin/invites");
  expect(inv.status).toBe(201);
  const { code } = (await inv.json()) as { code: string };
  const email = `ses-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(inviteUrl);
  await c.register(email, pw, DEFAULT_KDF, code);
  await c.login(email, pw);
  return { c, email };
}

describe("admin: ending sessions", () => {
  it("checks the token and the id", async () => {
    const id = newId();
    expect((await admin("DELETE", `/api/admin/accounts/${id}/sessions`, null)).status).toBe(401);
    expect((await admin("DELETE", `/api/admin/accounts/${id}/sessions`, adminToken + "x")).status).toBe(401);
    expect((await admin("DELETE", "/api/admin/sessions", null)).status).toBe(401);
    expect((await admin("DELETE", "/api/admin/accounts/bad%21id/sessions")).status).toBe(400);
    expect((await admin("DELETE", `/api/admin/accounts/${id}/sessions`)).status).toBe(404);
    const off = await fetch(`${inject("baseUrl")}/api/admin/sessions`, { method: "DELETE", headers: { authorization: `Bearer ${adminToken}` } });
    expect(off.status).toBe(404);
  });

  it("ends one account's sessions only; the others keep theirs; the account signs in again", async () => {
    const a = await account("one");
    const b = await account("other");
    const second = new CapClient(inviteUrl);
    await second.login(a.email, pw);
    const ta = a.c.token!;
    const ta2 = second.token!;
    const tb = b.c.token!;
    expect(await me(ta)).toBe(200);

    const r = await admin("DELETE", `/api/admin/accounts/${a.c.accountId}/sessions`);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ revoked: 2 });
    expect(await me(ta)).toBe(401);
    expect(await me(ta2)).toBe(401);
    expect(await me(tb)).toBe(200);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'admin_sessions_revoke' AND account_id = '${a.c.accountId}'`)[0]!.n).toBe(1);

    const again = new CapClient(inviteUrl);
    await again.login(a.email, pw);
    expect(await me(again.token!)).toBe(200);
  });

  it("ends everyone's sessions", async () => {
    const a = await account("all-a");
    const b = await account("all-b");
    const r = await admin("DELETE", "/api/admin/sessions");
    expect(r.status).toBe(200);
    expect(((await r.json()) as { revoked: number }).revoked).toBeGreaterThanOrEqual(2);
    expect(await me(a.c.token!)).toBe(401);
    expect(await me(b.c.token!)).toBe(401);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM session`)[0]!.n).toBe(0);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'admin_sessions_revoke_all' AND account_id IS NULL`)[0]!.n).toBeGreaterThan(0);
  });
});
