// #1762 (audit T-60, docs/PQ_SHARING.md §3.4–§3.5 phase 2): moving shared vaults and emergency access
// to the post-quantum (X-Wing) keys. A member's own device writes its v2 key into the roster; the owner
// re-seals to the pinned v2 keys and rotates once; a v2 key the server invents is never sealed to.
// Emergency access: the grantee's tag is checked against the v1 key the grantor pinned under its VK.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, newId, toB64url, xwingKeyPair } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "upgrade v2 test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function account(tag: string) {
  const email = `upg-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const sealOf = (vault: string, acct: string) =>
  sql<{ w: string }>(`SELECT wrapped_vault_key AS w FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${acct}'`)[0]!.w;
const isV2 = (s: string) => s.startsWith("x2.");

describe("post-quantum upgrade of shared vaults (§3.4, §3.5 phase 2)", () => {
  it("a member's own v2 key goes into the roster; the owner re-seals to it and rotates once", async () => {
    const a = await account("own");
    const b = await account("mem");
    const vault = await a.c.createSharedVault();
    const id = newId();
    await a.c.putItem(id, 0, { title: "before" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await b.c.reloadVaults();
    expect(isV2(sealOf(vault, b.c.accountId!))).toBe(false);
    const gen0 = sql<{ g: number }>(`SELECT key_gen AS g FROM vault WHERE id = '${vault}'`)[0]!.g;

    expect(await b.c.upgradeMyRosterKeys()).toEqual([vault]);
    expect(await b.c.upgradeMyRosterKeys()).toEqual([]); // already there

    expect(await a.c.upgradeVault(vault)).toBe(true);
    expect(sql<{ g: number }>(`SELECT key_gen AS g FROM vault WHERE id = '${vault}'`)[0]!.g).toBe(gen0 + 1);
    expect(isV2(sealOf(vault, b.c.accountId!))).toBe(true);
    expect(isV2(sealOf(vault, a.c.accountId!))).toBe(true);
    // once is enough
    expect(await a.c.upgradeVault(vault)).toBe(false);

    // both open the new key (with their X-Wing seeds) and read and write the vault
    const fresh = new CapClient(baseUrl);
    await fresh.login(b.email, pw);
    const it = (await fresh.sync()).items.find((i) => i.id === id)!;
    expect(it.body).toMatchObject({ title: "before" });
    await fresh.putItem(id, it.revision, { title: "after" }, vault);
    const again = new CapClient(baseUrl);
    await again.login(a.email, pw);
    expect((await again.sync()).items.find((i) => i.id === id)!.body).toMatchObject({ title: "after" });
  });

  it("a v2 key the server lists for a member that never upgraded is not sealed to", async () => {
    const a = await account("own2");
    const b = await account("mem2");
    const c = await account("mem3");
    const vault = await a.c.createSharedVault();
    const id = newId();
    await a.c.putItem(id, 0, { title: "s" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "write");
    await b.c.reloadVaults();
    await b.c.upgradeMyRosterKeys();
    // the server hands out its own X-Wing key for c (c never wrote one into the roster)
    const forged = toB64url(xwingKeyPair().publicKey);
    sql(`UPDATE account SET public_key_v2 = '${forged}' WHERE id = '${c.c.accountId}'`);
    expect((await a.c.vaultMembers(vault)).find((m) => m.account_id === c.c.accountId)!.public_key_v2).toBe(forged);

    expect(await a.c.upgradeVault(vault)).toBe(true);
    expect(isV2(sealOf(vault, b.c.accountId!))).toBe(true);
    expect(isV2(sealOf(vault, c.c.accountId!))).toBe(false); // still v1, to the pinned v1 key
    await c.c.reloadVaults();
    expect((await c.c.sync()).items.find((i) => i.id === id)!.body).toMatchObject({ title: "s" });

    // and when the server swaps b's listed v2 key after b upgraded, the roster's key is used, not the listed one
    sql(`UPDATE account SET public_key_v2 = '${toB64url(xwingKeyPair().publicKey)}' WHERE id = '${b.c.accountId}'`);
    await c.c.upgradeMyRosterKeys().catch(() => []); // c's own device holds the real seed: its unlock refuses the forged key
    const b2 = new CapClient(baseUrl);
    await expect(b2.login(b.email, pw)).rejects.toThrow(/post-quantum public key/);
  });

  it("removing a member seals the new key to the pinned v2 keys too", async () => {
    const a = await account("own3");
    const b = await account("mem4");
    const c = await account("mem5");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "write");
    await b.c.reloadVaults();
    await b.c.upgradeMyRosterKeys();
    await a.c.removeVaultMember(vault, c.c.accountId!);
    expect(isV2(sealOf(vault, b.c.accountId!))).toBe(true);
    expect(isV2(sealOf(vault, a.c.accountId!))).toBe(true);
    // the removal already sealed everyone with a v2 pin: no further rotation is needed
    expect(await a.c.upgradeVault(vault)).toBe(false);
  });

  it("only an owner rotates; a rotation that leaves a member out is refused", async () => {
    const a = await account("own4");
    const b = await account("mem6");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await b.c.reloadVaults();
    await expect(b.c.upgradeVault(vault)).rejects.toThrow(/only an owner/);
    // straight to the server: a member cannot rotate, and an owner's rotation must cover every member
    const token = (a.c as unknown as { token: string }).token;
    const r = await fetch(`${baseUrl}/api/vaults/${vault}/rotate`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}`, origin: baseUrl },
      body: JSON.stringify({ key_gen: 0, members: {}, items: [] }),
    });
    expect([400, 401, 403, 409]).toContain(r.status);
    expect(sql<{ g: number }>(`SELECT key_gen AS g FROM vault WHERE id = '${vault}'`)[0]!.g).toBe(0);
  });
});

describe("post-quantum upgrade of emergency access (§3.4)", () => {
  it("the grantee's tag verifies against the grantor's pin; the VK is re-sealed with X-Wing and still opens", async () => {
    const g = await account("grantor");
    const m = await account("grantee");
    const id = await g.c.addTrustedContact(await m.c.myContactCode(1), "view", 3);
    expect(sql<{ p: string | null }>(`SELECT grantee_pin AS p FROM emergency_access WHERE id = '${id}'`)[0]!.p).toBeTruthy();
    expect(await m.c.offerEmergencyUpgrades()).toBe(1);
    expect(await m.c.offerEmergencyUpgrades()).toBe(0); // already offered
    expect(await g.c.resealEmergencyContacts()).toEqual({ resealed: [id], refused: [], needCode: [] });
    expect(isV2(sql<{ w: string }>(`SELECT wrapped_vk AS w FROM emergency_access WHERE id = '${id}'`)[0]!.w)).toBe(true);
    expect((await g.c.emergencyAccess()).trusted[0]!.seal).toBe(2);
    // nothing left to do on either side
    expect(await m.c.offerEmergencyUpgrades()).toBe(0);
    expect(await g.c.resealEmergencyContacts()).toEqual({ resealed: [], refused: [], needCode: [] });

    // the grantee opens the grantor's vault with its X-Wing seed
    const item = newId();
    await g.c.putItem(item, 0, { title: "will" });
    await m.c.requestEmergency(id);
    await g.c.approveEmergency(id);
    const vault = await m.c.openEmergencyVault(id);
    expect((await m.c.sync()).items.find((i) => i.id === item && i.vault_id === vault)!.body).toMatchObject({ title: "will" });
  });

  it("a tag or key the server makes up is refused and nothing is sealed; a row without a pin asks for a new code", async () => {
    const g = await account("grantor2");
    const m = await account("grantee2");
    const id = await g.c.addTrustedContact(await m.c.myContactCode(1), "view", 3);
    const before = sql<{ w: string }>(`SELECT wrapped_vk AS w FROM emergency_access WHERE id = '${id}'`)[0]!.w;
    // the server writes an upgrade of its own (a key it holds, with a tag it cannot make)
    const fake = toB64url(xwingKeyPair().publicKey);
    sql(`UPDATE emergency_access SET upgrade_pk2 = '${fake}', upgrade_tag = '${"A".repeat(43)}' WHERE id = '${id}'`);
    expect(await g.c.resealEmergencyContacts()).toEqual({ resealed: [], refused: [id], needCode: [] });
    // the grantee's real tag, moved onto the server's key, does not verify either
    await m.c.offerEmergencyUpgrades().catch(() => 0);
    sql(`UPDATE emergency_access SET upgrade_pk2 = NULL, upgrade_tag = NULL WHERE id = '${id}'`);
    expect(await m.c.offerEmergencyUpgrades()).toBe(1);
    sql(`UPDATE emergency_access SET upgrade_pk2 = '${fake}' WHERE id = '${id}'`);
    expect(await g.c.resealEmergencyContacts()).toEqual({ resealed: [], refused: [id], needCode: [] });
    expect(sql<{ w: string }>(`SELECT wrapped_vk AS w FROM emergency_access WHERE id = '${id}'`)[0]!.w).toBe(before);

    // a grant made before the pin existed
    sql(`UPDATE emergency_access SET grantee_pin = NULL WHERE id = '${id}'`);
    expect(await g.c.resealEmergencyContacts()).toEqual({ resealed: [], refused: [], needCode: [id] });
  });

  it("the server refuses an upgrade with a key that is not the grantee's, and a v1 seal in its place", async () => {
    const g = await account("grantor3");
    const m = await account("grantee3");
    const id = await g.c.addTrustedContact(await m.c.myContactCode(1), "view", 3);
    const mt = (m.c as unknown as { token: string }).token;
    const r = await fetch(`${baseUrl}/api/emergency/${id}/upgrade`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${mt}`, origin: baseUrl },
      body: JSON.stringify({ public_key_v2: toB64url(xwingKeyPair().publicKey), tag: "A".repeat(43) }),
    });
    expect([401, 409]).toContain(r.status);
    expect(sql<{ p: string | null }>(`SELECT upgrade_pk2 AS p FROM emergency_access WHERE id = '${id}'`)[0]!.p).toBeNull();
  });
});
