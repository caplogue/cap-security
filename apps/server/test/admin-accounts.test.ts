// The admin removes an account (DELETE /api/admin/accounts/:id, bearer ADMIN_TOKEN):
// the same removal the holder gets from POST /api/account/delete, without their
// master password, refused (409) in the same cases.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, DEFAULT_KDF, newId, memoryDeviceKeys, newDeviceKey } from "@cap/core";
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

const pw = "admin account delete test master password, long enough";
const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : 0));

async function account(tag: string) {
  const inv = await admin("POST", "/api/admin/invites");
  expect(inv.status).toBe(201);
  const { code } = (await inv.json()) as { code: string };
  const email = `adm-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(inviteUrl);
  await c.register(email, pw, DEFAULT_KDF, code);
  await c.login(email, pw);
  return { c, email };
}

describe("admin: deleting an account", () => {
  it("checks the token and the id", async () => {
    const id = newId();
    expect((await admin("DELETE", `/api/admin/accounts/${id}`, null)).status).toBe(401);
    expect((await admin("DELETE", `/api/admin/accounts/${id}`, adminToken + "x")).status).toBe(401);
    expect((await admin("DELETE", "/api/admin/accounts/bad%21id")).status).toBe(400);
    expect((await admin("DELETE", `/api/admin/accounts/${id}`)).status).toBe(404);
    // off where ADMIN_TOKEN is not set
    const off = await fetch(`${inject("baseUrl")}/api/admin/accounts/${id}`, { method: "DELETE", headers: { authorization: `Bearer ${adminToken}` } });
    expect(off.status).toBe(404);
  });

  it("removes the account and its vaults; the session and the password stop working", async () => {
    const a = await account("gone");
    await a.c.putItem(newId(), 0, { title: "Bank", password: "x" });
    const shared = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "solo" }, shared);
    const id = a.c.accountId!;
    const token = a.c.token!;
    // the invite keeps the name of the key that made it (never its value): the ops mail tells a test- key's own clean-up by it
    expect(sql(`SELECT made_by FROM invite WHERE used_by = '${id}'`)).toEqual([{ made_by: "(ADMIN_TOKEN)" }]);

    const r = await admin("DELETE", `/api/admin/accounts/${id}`);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true, vaults: 2, files: 0 });

    expect(sql(`SELECT id FROM account WHERE id = '${id}'`)).toEqual([]);
    expect(sql(`SELECT id FROM vault WHERE id IN ('${id}', '${shared}')`)).toEqual([]);
    expect(sql(`SELECT id FROM item WHERE vault_id IN ('${id}', '${shared}')`)).toEqual([]);
    expect(sql(`SELECT 1 AS x FROM session WHERE account_id = '${id}'`)).toEqual([]);
    expect(sql(`SELECT 1 AS x FROM audit WHERE account_id = '${id}'`)).toEqual([]);
    expect(sql(`SELECT 1 AS x FROM invite WHERE used_by = '${id}'`)).toEqual([]);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'admin_account_delete' AND account_id IS NULL AND ip IS NULL`)[0]!.n).toBeGreaterThan(0);

    expect((await fetch(`${inviteUrl}/api/account`, { headers: { authorization: `Bearer ${token}` } })).status).toBe(401);
    // a deleted account gets the fake prelogin answer, which may ask for a device key (v0.22):
    // give it one, so the sign-in reaches the server either way
    const gone = new CapClient(inviteUrl);
    gone.deviceKeys = memoryDeviceKeys({ [a.email]: newDeviceKey() });
    expect(await status(gone.login(a.email, pw))).toBe(401);
    expect((await admin("DELETE", `/api/admin/accounts/${id}`)).status).toBe(404);
  });

  it("is refused while the account is the only owner of a shared vault other people use", async () => {
    const a = await account("owner");
    const b = await account("member");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "read");

    const r = await admin("DELETE", `/api/admin/accounts/${a.c.accountId}`);
    expect(r.status).toBe(409);
    expect(await r.json()).toEqual({ error: "the account cannot be deleted yet", shared_vaults: [vault], domains: [] });
    expect(sql(`SELECT id FROM account WHERE id = '${a.c.accountId}'`)).toHaveLength(1);

    // with the member gone, it goes through
    await a.c.removeVaultMember(vault, b.c.accountId!);
    expect((await admin("DELETE", `/api/admin/accounts/${a.c.accountId}`)).status).toBe(200);
  });
});
