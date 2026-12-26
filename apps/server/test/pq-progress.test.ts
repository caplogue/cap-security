// #3640 (PQ_MIGRATION.md §2): the post-quantum steps of shared vaults, counted. The owner sees each of
// their own shared vaults at the step it reached (keys → rotated → v1_off) and how many of their service
// accounts predate #1818; nobody else's vault shows. The operator sees totals only.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, DEFAULT_KDF, newId, newServiceAccount, sealVaultKey, toB64url, wrap } from "@cap/core";

const baseUrl = inject("baseUrl");
const inviteUrl = inject("inviteUrl");
const adminToken = inject("adminToken");
spreadIps();
const pw = "pq progress test master password, long enough";

type Progress = {
  my_key_v2: boolean;
  vaults: { id: string; stage: string; people: number; no_v2_key: number; v1_seals: number }[];
  stages: Record<string, number>;
  old_service_accounts: number;
};
const call = <T>(c: CapClient, method: string, path: string, body?: unknown) =>
  (c as unknown as { call<R>(m: string, p: string, b?: unknown): Promise<R> }).call<T>(method, path, body);
const progress = (c: CapClient) => call<Progress>(c, "GET", "/api/account/pq");

async function account(tag: string) {
  const email = `pqp-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

/** A service account as an app from before #1818 makes it: X25519 only, a v1 seal (as in v1-off.test.ts). */
async function oldServiceAccount(o: { c: CapClient; email: string }, vault: string): Promise<string> {
  const c = o.c as unknown as {
    need(): { vk: Uint8Array };
    sharedVault(id: string): { key: Uint8Array; keyGen?: number };
    authKeyOf(e: string, p: string): Promise<Uint8Array>;
  };
  const sa = await newServiceAccount(baseUrl);
  const v = c.sharedVault(vault);
  await call(o.c, "POST", "/api/service-accounts", {
    account_id: sa.accountId,
    name: "old ci",
    public_key: toB64url(sa.keys.publicKey),
    key_seal: await wrap(c.need().vk, sa.keys.publicKey, `cap/v1/sa-pub|${sa.accountId}`),
    ak: toB64url(sa.keys.ak),
    owner_ak: toB64url(await c.authKeyOf(o.email, pw)),
    grants: [{ vault_id: vault, role: "read", key_gen: v.keyGen ?? 0, wrapped_vault_key: await sealVaultKey(sa.keys.publicKey, v.key, vault, sa.accountId) }],
  });
  return sa.accountId;
}

describe("the owner's post-quantum progress (GET /api/account/pq)", () => {
  it("needs a session", async () => {
    expect((await fetch(`${baseUrl}/api/account/pq`)).status).toBe(401);
  });

  it("counts each step right, and an old service account", async () => {
    const a = await account("own");
    const b = await account("mem");
    const fresh = await progress(a.c);
    expect(fresh).toMatchObject({ my_key_v2: true, vaults: [], old_service_accounts: 0, stages: { waiting: 0, keys: 0, rotated: 0, v1_off: 0 } });

    // rotated: only the owner, sealed with X-Wing (a lone owner never turns v1-off)
    const solo = await a.c.createSharedVault();
    // keys: a member added by an old (v1) code — everyone has both keys, but one seal is still v1
    const keys = await a.c.createSharedVault();
    await a.c.addVaultMember(keys, await b.c.myContactCode(1), "write");
    // waiting: a service account from before #1818 has no X-Wing key at all
    const waiting = await a.c.createSharedVault();
    await oldServiceAccount(a, waiting);

    let p = await progress(a.c);
    const stageOf = (id: string) => p.vaults.find((v) => v.id === id)?.stage;
    expect(stageOf(solo)).toBe("rotated");
    expect(stageOf(keys)).toBe("keys");
    expect(p.vaults.find((v) => v.id === keys)).toMatchObject({ people: 2, no_v2_key: 0, v1_seals: 1 });
    expect(stageOf(waiting)).toBe("waiting");
    expect(p.vaults.find((v) => v.id === waiting)).toMatchObject({ people: 1, no_v2_key: 1 });
    expect(p.stages).toEqual({ waiting: 1, keys: 1, rotated: 1, v1_off: 0 });
    expect(p.old_service_accounts).toBe(1);

    // v1_off: the owner re-protects (phase-2 rotation) once the member's key is in the roster
    await b.c.reloadVaults();
    await b.c.upgradeMyRosterKeys();
    expect(await a.c.upgradeVault(keys)).toBe(true);
    p = await progress(a.c);
    expect(stageOf(keys)).toBe("v1_off");
    expect(p.stages).toEqual({ waiting: 1, keys: 0, rotated: 1, v1_off: 1 });
  });

  it("shows no one else's vault: not to a member, not to a stranger", async () => {
    const a = await account("own2");
    const b = await account("mem2");
    const s = await account("stranger");
    const vault = await a.c.createSharedVault();
    // the old service account first: an all-v2 vault of two people takes no v1 seal (#1765)
    await oldServiceAccount(a, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    expect((await progress(a.c)).vaults.map((v) => v.id)).toEqual([vault]);
    // a member who is not the owner cannot rotate, so the vault is not theirs to count
    const pb = await progress(b.c);
    expect(pb.vaults).toEqual([]);
    expect(pb.old_service_accounts).toBe(0);
    const ps = await progress(s.c);
    expect(ps).toMatchObject({ vaults: [], old_service_accounts: 0 });
    expect(JSON.stringify(ps)).not.toContain(vault);
  });
});

describe("the operator's totals (GET /api/admin/pq)", () => {
  const admin = (token: string | null = adminToken) =>
    fetch(`${inviteUrl}/api/admin/pq`, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });

  it("checks the token; off where no admin token is set", async () => {
    expect((await admin(null)).status).toBe(401);
    expect((await admin(adminToken + "x")).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/admin/pq`, { headers: { authorization: `Bearer ${adminToken}` } })).status).toBe(404);
  });

  it("gives totals only: no vault id, account or email", async () => {
    const before = (await (await admin()).json()) as { shared_vaults: number; stages: Record<string, number> };
    const inv = await fetch(`${inviteUrl}/api/admin/invites`, { method: "POST", headers: { authorization: `Bearer ${adminToken}` } });
    const { code } = (await inv.json()) as { code: string };
    const email = `pqp-admin-${Date.now()}@example.test`;
    const c = new CapClient(inviteUrl);
    await c.register(email, pw, DEFAULT_KDF, code);
    await c.login(email, pw);
    const vault = await c.createSharedVault();
    await c.putItem(newId(), 0, { title: "Bank of somewhere" }, vault);

    const res = await admin();
    expect(res.status).toBe(200);
    const text = await res.text();
    const after = JSON.parse(text) as { shared_vaults: number; stages: Record<string, number>; old_service_accounts: number; people_with_keys: number };
    expect(Object.keys(after).sort()).toEqual(["old_service_accounts", "people_with_keys", "people_without_v2_key", "shared_vaults", "stages"]);
    expect(after.shared_vaults).toBe(before.shared_vaults + 1);
    expect(after.stages.rotated).toBe(before.stages.rotated! + 1);
    for (const secret of [vault, c.accountId!, email, "Bank"]) expect(text).not.toContain(secret);
  });
});
