// Emergency access (v0.7): a trusted contact gets the grantor's VK only after the
// grantor approves or the wait passes by the server's clock, and never once the
// grantor rejects or removes them. The server only ever holds the sealed VK.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, fromB64url, newId, openEmergencyKey } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const api = (token: string, method: string, path: string, body?: unknown) =>
  fetch(baseUrl + path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const pw = "emergency test master password, long enough";
const DAY = 24 * 60 * 60 * 1000;

async function account(tag: string) {
  const email = `em-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return c;
}

/** Moves a pending request back in time, as if `days` had passed on the server. */
const age = (id: string, days: number) => sql(`UPDATE emergency_access SET requested_at = requested_at - ${days * DAY} WHERE id = '${id}'`);

/** The grantee's view of one row, straight from the API (wrapped_vk included). */
async function asGrantee(c: CapClient, id: string) {
  const r = (await (await api(c.token!, "GET", "/api/emergency")).json()) as { trusted_by: { id: string; state: string; wrapped_vk: string | null }[] };
  return r.trusted_by.find((x) => x.id === id)!;
}

describe("emergency access", () => {
  it("hands over the sealed VK only after the wait, and the grantee then reads the grantor's vault", async () => {
    const grantor = await account("grantor");
    const grantee = await account("grantee");
    const itemId = newId();
    await grantor.putItem(itemId, 0, { title: "for my family" });

    const id = await grantor.addTrustedContact(await grantee.myContactCode(1), "view", 3);
    const list = await grantee.emergencyAccess();
    expect(list.trustedBy).toMatchObject([{ id, account_id: grantor.accountId, access: "view", wait_days: 3, state: "idle" }]);
    expect((await grantor.emergencyAccess()).trusted).toMatchObject([{ id, account_id: grantee.accountId, state: "idle" }]);

    // before any request: no key, no vault
    expect((await asGrantee(grantee, id)).wrapped_vk).toBeNull();
    await expect(grantee.openEmergencyVault(id)).rejects.toThrow(/not granted/);
    expect((await api(grantee.token!, "GET", `/api/sync?since=0&vault=${grantor.accountId}`)).status).toBe(404);

    const req = await grantee.requestEmergency(id);
    expect(req.state).toBe("requested");
    expect((await api(grantee.token!, "POST", `/api/emergency/${id}/request`, {})).status).toBe(409);
    // the grantor sees the request and when it opens; the grantor's own audit log records it
    const [mine] = (await grantor.emergencyAccess()).trusted;
    expect(mine).toMatchObject({ state: "requested" });
    expect(mine!.opens_at! - mine!.requested_at!).toBe(3 * DAY);
    expect(sql(`SELECT kind FROM audit WHERE account_id = '${grantor.accountId}' AND kind = 'emergency_requested'`)).toHaveLength(1);

    // during the wait (1 day short of 3): still nothing
    age(id, 2);
    expect((await asGrantee(grantee, id))).toMatchObject({ state: "requested", wrapped_vk: null });
    await expect(grantee.openEmergencyVault(id)).rejects.toThrow(/not granted/);
    expect((await api(grantee.token!, "GET", `/api/sync?since=0&vault=${grantor.accountId}`)).status).toBe(404);

    // after the wait: the sealed VK, and read-only access to the grantor's personal vault
    age(id, 1);
    expect((await asGrantee(grantee, id)).state).toBe("granted");
    const vaultId = await grantee.openEmergencyVault(id);
    expect(vaultId).toBe(grantor.accountId);
    expect(grantee.vaults()).toContainEqual({ id: vaultId, kind: "emergency", role: "read" });
    const s = await grantee.sync();
    expect(s.items.filter((i) => i.vault_id === vaultId).map((i) => i.body?.title)).toEqual(["for my family"]);
    // view only: writes are refused
    await expect(grantee.putItem(newId(), 0, { title: "x" }, vaultId)).rejects.toMatchObject({ status: 403 });
  });

  it("the grantor approving early grants at once; takeover may write", async () => {
    const grantor = await account("early");
    const grantee = await account("early-g");
    const id = await grantor.addTrustedContact(await grantee.myContactCode(1), "takeover", 30);
    // approve needs a pending request
    expect((await api(grantor.token!, "POST", `/api/emergency/${id}/approve`, {})).status).toBe(409);
    await grantee.requestEmergency(id);
    // only the grantor may approve
    expect((await api(grantee.token!, "POST", `/api/emergency/${id}/approve`, {})).status).toBe(404);
    await grantor.approveEmergency(id);
    expect((await grantor.emergencyAccess()).trusted[0]).toMatchObject({ state: "granted", opens_at: null });
    const vaultId = await grantee.openEmergencyVault(id);
    expect(grantee.vaults()).toContainEqual({ id: vaultId, kind: "emergency", role: "write" });
    const it2 = newId();
    expect(await grantee.putItem(it2, 0, { title: "written by the contact" }, vaultId)).toBe(1);
    expect((await grantor.sync()).items.map((i) => i.body?.title)).toEqual(["written by the contact"]);
  });

  it("a rejection or removal stops the grantee, even after the wait", async () => {
    const grantor = await account("rej");
    const grantee = await account("rej-g");
    const id = await grantor.addTrustedContact(await grantee.myContactCode(1), "view", 1);

    // rejected during the wait: the clock passing afterwards does not grant anything
    await grantee.requestEmergency(id);
    expect((await api(grantee.token!, "POST", `/api/emergency/${id}/reject`, {})).status).toBe(404); // not the grantee's call
    await grantor.rejectEmergency(id);
    age(id, 5);
    expect(await asGrantee(grantee, id)).toMatchObject({ state: "idle", wrapped_vk: null });
    await expect(grantee.openEmergencyVault(id)).rejects.toThrow(/not granted/);
    expect((await api(grantee.token!, "GET", `/api/sync?since=0&vault=${grantor.accountId}`)).status).toBe(404);

    // granted, then taken back: the server stops serving the key and the vault
    await grantee.requestEmergency(id);
    age(id, 1);
    expect((await asGrantee(grantee, id)).state).toBe("granted");
    await grantor.rejectEmergency(id);
    expect(await asGrantee(grantee, id)).toMatchObject({ state: "idle", wrapped_vk: null });
    expect((await api(grantee.token!, "GET", `/api/sync?since=0&vault=${grantor.accountId}`)).status).toBe(404);

    // removed: the sealed VK is gone from the server
    await grantee.requestEmergency(id);
    age(id, 1);
    await grantor.removeEmergency(id);
    expect(sql(`SELECT id FROM emergency_access WHERE id = '${id}'`)).toEqual([]);
    expect((await grantee.emergencyAccess()).trustedBy).toEqual([]);
    expect((await api(grantee.token!, "GET", `/api/sync?since=0&vault=${grantor.accountId}`)).status).toBe(404);
    expect((await api(grantee.token!, "POST", `/api/emergency/${id}/request`, {})).status).toBe(404);
  });

  it("the server holds only the VK sealed to the grantee, never the VK", async () => {
    const grantor = await account("seal");
    const grantee = await account("seal-g");
    const outsider = await account("seal-o");
    const id = await grantor.addTrustedContact(await grantee.myContactCode(1), "view", 1);
    const [row] = sql<{ wrapped_vk: string }>(`SELECT wrapped_vk FROM emergency_access WHERE id = '${id}'`);
    // ephemeral public key "." version ∥ nonce ∥ AES-GCM(32-byte VK) ∥ tag
    const [epk, ct] = row!.wrapped_vk.split(".");
    expect(fromB64url(epk!)).toHaveLength(32);
    expect(fromB64url(ct!)).toHaveLength(1 + 12 + 32 + 16);
    // nothing else on the row or in the request could carry the VK: the stored
    // form opens only with the grantee's private key and names both accounts
    const sk = (grantee as unknown as { keys: { sk: Uint8Array } }).keys.sk;
    const vk = await openEmergencyKey(sk, row!.wrapped_vk, grantor.accountId!, grantee.accountId!);
    expect(vk).toEqual((grantor as unknown as { keys: { vk: Uint8Array } }).keys.vk);
    await expect(openEmergencyKey(sk, row!.wrapped_vk, grantor.accountId!, outsider.accountId!)).rejects.toThrow();
    const osk = (outsider as unknown as { keys: { sk: Uint8Array } }).keys.sk;
    await expect(openEmergencyKey(osk, row!.wrapped_vk, grantor.accountId!, grantee.accountId!)).rejects.toThrow();
    // the server refuses a raw key where a sealed one belongs
    const raw = {
      id: newId(),
      grantee_id: outsider.accountId,
      grantee_public_key: (await outsider.myContactCode(1)).split(".")[1],
      access: "view",
      wait_days: 1,
      wrapped_vk: "A".repeat(43),
    };
    expect((await api(grantor.token!, "POST", "/api/emergency", raw)).status).toBe(400);
  });

  it("refuses bad contact codes, self, out-of-range waits and strangers", async () => {
    const a = await account("bad");
    const b = await account("bad-b");
    const c = await account("bad-c");
    const code = await b.myContactCode(1);
    await expect(a.addTrustedContact(await a.myContactCode(1), "view", 3)).rejects.toThrow(/own/);
    await expect(a.addTrustedContact("not a code", "view", 3)).rejects.toThrow(/contact code/);
    // a code whose key is not the account's (typo, or a key the server would like you to use)
    const wrongKey = `${b.accountId}.${(await c.myContactCode(1)).split(".")[1]}`;
    await expect(a.addTrustedContact(wrongKey, "view", 3)).rejects.toMatchObject({ status: 404 });
    await expect(a.addTrustedContact(code, "view", 0)).rejects.toMatchObject({ status: 400 });
    await expect(a.addTrustedContact(code, "view", 91)).rejects.toMatchObject({ status: 400 });
    const id = await a.addTrustedContact(code, "view", 7);
    await expect(a.addTrustedContact(code, "view", 7)).rejects.toMatchObject({ status: 409 });
    // a third account sees nothing and can do nothing
    expect(await c.emergencyAccess()).toEqual({ trusted: [], trustedBy: [] });
    for (const action of ["request", "reject", "approve"]) {
      expect((await api(c.token!, "POST", `/api/emergency/${id}/${action}`, {})).status).toBe(404);
    }
    expect((await api(c.token!, "DELETE", `/api/emergency/${id}`)).status).toBe(404);
    // the grantee may step down
    await b.removeEmergency(id);
    expect((await a.emergencyAccess()).trusted).toEqual([]);
  });
});
