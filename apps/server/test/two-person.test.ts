// Two-person approval of the high-value admin calls (#1639, ASVS V2.3.5, src/approval.ts).
// The twoUrl server has ADMIN_TWO_PERSON=1 and ADMIN_TOKENS "alice", "bob", "test-smoke" (accounts + pro) and "desk" (support).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { CapClient } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();

const twoUrl = inject("twoUrl");
const [alice, bob, testKey, desk] = inject("twoTokens") as [string, string, string, string];
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("twoPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const call = (method: string, path: string, token: string, approval?: string) =>
  fetch(twoUrl + path, { method, headers: { authorization: `Bearer ${token}`, ...(approval ? { "x-admin-approval": approval } : {}) } });

const pw = "two person approval test master password, long enough";
async function account(tag: string) {
  const email = `two-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(twoUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return c.accountId!;
}
const exists = (id: string) => sql<{ n: number }>(`SELECT COUNT(*) AS n FROM account WHERE id = '${id}'`)[0]!.n === 1;
const kinds = () => sql<{ kind: string }>("SELECT kind FROM audit ORDER BY rowid").map((r) => r.kind);

describe("admin: two-person approval (ADMIN_TWO_PERSON=1)", () => {
  it("without approval an account delete is 403 and queued; the account stays", async () => {
    const id = await account("queue");
    const r = await call("DELETE", `/api/admin/accounts/${id}`, alice);
    expect(r.status).toBe(403);
    const b = (await r.json()) as { error: string; approval_id: string };
    expect(b.error).toBe("approval required");
    expect(b.approval_id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(exists(id)).toBe(true);
    // an approval id that was never approved does not run it either
    expect((await call("DELETE", `/api/admin/accounts/${id}`, alice, b.approval_id)).status).toBe(403);
    expect(exists(id)).toBe(true);
  });

  it("the same name cannot approve its own request (403); a key without the scope cannot approve (403)", async () => {
    const id = await account("self");
    const { approval_id } = (await (await call("DELETE", `/api/admin/accounts/${id}`, alice)).json()) as { approval_id: string };
    expect((await call("POST", `/api/admin/approvals/${approval_id}/approve`, alice)).status).toBe(403);
    expect((await call("POST", `/api/admin/approvals/${approval_id}/approve`, desk)).status).toBe(403);
    expect((await call("DELETE", `/api/admin/accounts/${id}`, alice, approval_id)).status).toBe(403);
    expect(exists(id)).toBe(true);
    expect(kinds()).toContain("admin_approval_self");
  });

  it("approved by another name it runs once, only for that call and that caller", async () => {
    const id = await account("ok");
    const other = await account("other");
    const { approval_id } = (await (await call("DELETE", `/api/admin/accounts/${id}`, alice)).json()) as { approval_id: string };
    const list = (await (await call("GET", "/api/admin/approvals", bob)).json()) as { approvals: { id: string; requested_by: string }[] };
    expect(list.approvals.find((a) => a.id === approval_id)?.requested_by).toBe("alice");
    const ok = await call("POST", `/api/admin/approvals/${approval_id}/approve`, bob);
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { approved_by: string }).approved_by).toBe("bob");
    expect((await call("POST", `/api/admin/approvals/${approval_id}/approve`, bob)).status).toBe(409);
    // another target, or another caller, with this approval: 403
    expect((await call("DELETE", `/api/admin/accounts/${other}`, alice, approval_id)).status).toBe(403);
    expect((await call("DELETE", `/api/admin/accounts/${id}`, bob, approval_id)).status).toBe(403);
    expect(exists(id)).toBe(true);
    expect((await call("DELETE", `/api/admin/accounts/${id}`, alice, approval_id)).status).toBe(200);
    expect(exists(id)).toBe(false);
    expect(exists(other)).toBe(true);
    // used: a second run is refused
    expect((await call("DELETE", `/api/admin/accounts/${other}`, alice, approval_id)).status).toBe(403);
    expect(kinds()).toEqual(expect.arrayContaining(["admin_approval_request", "admin_approval_grant", "admin_approval_use", "admin_account_delete"]));
  });

  it("a request lapses after 24 hours: it can no longer be approved or used", async () => {
    const id = await account("late");
    const { approval_id } = (await (await call("DELETE", `/api/admin/accounts/${id}`, alice)).json()) as { approval_id: string };
    sql(`UPDATE admin_approval SET expires_at = ${Date.now() - 1000} WHERE id = '${approval_id}'`);
    expect((await call("POST", `/api/admin/approvals/${approval_id}/approve`, bob)).status).toBe(403);
    const id2 = await account("late2");
    const second = (await (await call("DELETE", `/api/admin/accounts/${id2}`, alice)).json()) as { approval_id: string };
    expect((await call("POST", `/api/admin/approvals/${second.approval_id}/approve`, bob)).status).toBe(200);
    sql(`UPDATE admin_approval SET expires_at = ${Date.now() - 1000} WHERE id = '${second.approval_id}'`);
    expect((await call("DELETE", `/api/admin/accounts/${id2}`, alice, second.approval_id)).status).toBe(403);
    expect(exists(id)).toBe(true);
    expect(exists(id2)).toBe(true);
  });

  it("a test- key deletes an account made in the last 24 hours without approval, and it is in the audit log", async () => {
    const id = await account("cleanup");
    const before = kinds().filter((k) => k === "admin_two_person_test_skip").length;
    expect((await call("DELETE", `/api/admin/accounts/${id}`, testKey)).status).toBe(200);
    expect(exists(id)).toBe(false);
    const after = kinds();
    expect(after.filter((k) => k === "admin_two_person_test_skip").length).toBe(before + 1);
    expect(after.at(-1)).toBe("admin_account_delete");
  });

  it("a test- key needs approval for an older account, and a non-test key never skips", async () => {
    const old = await account("old");
    sql(`UPDATE account SET created_at = ${Date.now() - 25 * 3600_000} WHERE id = '${old}'`);
    expect((await call("DELETE", `/api/admin/accounts/${old}`, testKey)).status).toBe(403);
    expect(exists(old)).toBe(true);
    const young = await account("young");
    expect((await call("DELETE", `/api/admin/accounts/${young}`, alice)).status).toBe(403);
    expect(exists(young)).toBe(true);
  });
});
