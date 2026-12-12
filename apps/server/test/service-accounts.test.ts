// v1.1 service accounts: a token that opens only the shared vaults its owner gave it
// (read or write), decrypted on the machine that runs it; revoking it (or taking a vault
// away) rotates the vault key; its session can do nothing beyond items of its vaults.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, newId, newServiceAccount, parseServiceToken, sealVaultKeyV2, toB64url, wrap } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "service account test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : String(e)));

async function account(tag: string) {
  const email = `sa-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const titles = async (c: CapClient, vaultId: string) =>
  (await c.sync()).items.filter((i) => i.vault_id === vaultId && !i.deleted).map((i) => i.body?.title).sort();

const tokenOf = (c: CapClient) => (c as unknown as { token: string }).token;

describe("service accounts", () => {
  it("opens only the vaults given, reads and writes by role, and the server never holds a key that opens them", async () => {
    const o = await account("own");
    const team = await o.c.createSharedVault();
    const ro = await o.c.createSharedVault();
    const other = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "db password" }, team);
    await o.c.putItem(newId(), 0, { title: "readonly key" }, ro);
    await o.c.putItem(newId(), 0, { title: "not for ci" }, other);
    await o.c.putItem(newId(), 0, { title: "personal" });

    const made = await o.c.createServiceAccount("ci", o.email, pw, {
      vaults: [
        { vaultId: team, role: "write" },
        { vaultId: ro, role: "read" },
      ],
    });
    expect(made.token).toMatch(/^capsa_/);
    expect(parseServiceToken(made.token).accountId).toBe(made.id);
    // the token itself is not on the server: only the auth key's hash and the public key
    const row = sql<{ wrapped_vk: string; wrapped_private_key: string; service_owner: string; auth_hash: string }>(
      `SELECT wrapped_vk, wrapped_private_key, service_owner, auth_hash FROM account WHERE id = '${made.id}'`,
    )[0]!;
    expect(row).toMatchObject({ wrapped_vk: "", wrapped_private_key: "-", service_owner: o.c.accountId });
    expect(JSON.stringify(sql(`SELECT * FROM account WHERE id = '${made.id}'`))).not.toContain(parseServiceToken(made.token).accountId + ".");

    const sa = new CapClient(baseUrl);
    await sa.loginService(made.token);
    expect(sa.isService).toBe(true);
    expect(sa.personalVaultId).toBeNull();
    expect(sa.vaults().map((v) => [v.id, v.role]).sort()).toEqual([[ro, "read"], [team, "write"]].sort());
    expect(await titles(sa, team)).toEqual(["db password"]);
    expect(await titles(sa, ro)).toEqual(["readonly key"]);
    const all = (await sa.sync()).items.map((i) => i.body?.title);
    expect(all).not.toContain("not for ci");
    expect(all).not.toContain("personal");

    // write where allowed (no vault named: the first it may write), refused where read only
    const id = newId();
    await sa.putItem(id, 0, { title: "from ci" });
    expect(await titles(o.c, team)).toEqual(["db password", "from ci"]);
    await expect(sa.putItem(newId(), 0, { title: "nope" }, ro)).rejects.toThrow();
    await sa.deleteItem(id, 1, team);
    expect(await titles(o.c, team)).toEqual(["db password"]);

    // nothing beyond items: no vaults, members, account settings, MCP tokens or other service accounts
    expect(await status(sa.createSharedVault())).toBe(403);
    expect(await status(sa.vaultMembers(team))).toBe(403);
    expect(await status(sa.serviceAccounts())).toBe(403);
    for (const [m, p] of [["GET", "/api/account"], ["GET", "/api/mcp-tokens"], ["GET", "/api/sessions"], ["POST", "/api/account/delete"]] as const) {
      const r = await fetch(baseUrl + p, { method: m, headers: { authorization: `Bearer ${tokenOf(sa)}`, "content-type": "application/json" }, body: m === "POST" ? "{}" : undefined });
      expect(r.status, p).toBe(403);
    }
    // the ordinary sign-in does not take a service account
    const viaLogin = await fetch(baseUrl + "/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: `sa.${made.id.toLowerCase()}@service.invalid`, ak: "A".repeat(43) }),
    });
    expect(viaLogin.status).toBe(401);
  });

  it("the owner lists, grants, takes away (rotating the key) and deletes; a wrong or expired token is refused", async () => {
    const o = await account("mgr");
    const a = await o.c.createSharedVault();
    const b = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "in b" }, b);
    const made = await o.c.createServiceAccount("deploy", o.email, pw, { days: 30, vaults: [{ vaultId: a, role: "read" }] });
    let list = await o.c.serviceAccounts();
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ id: made.id, name: "deploy", vaults: [{ vault_id: a, role: "read" }] });
    expect(list[0]!.expires_at! - Date.now()).toBeGreaterThan(29 * 86400_000);

    // a later grant: the owner's device checks the public key it kept when making it
    await o.c.grantServiceAccount(made.id, b, "write");
    const sa = new CapClient(baseUrl);
    await sa.loginService(made.token);
    expect(await titles(sa, b)).toEqual(["in b"]);
    // the members list shows it by name, not by a made-up email
    const members = await o.c.vaultMembers(b);
    expect(members.find((m) => m.account_id === made.id)).toMatchObject({ email: "", role: "write" });

    // a swapped public key on the server is caught before anything is sealed to it
    const [kept] = sql<{ public_key: string }>(`SELECT public_key FROM account WHERE id = '${made.id}'`);
    sql(`UPDATE account SET public_key = '${"A".repeat(43)}' WHERE id = '${made.id}'`);
    const c2 = await o.c.createSharedVault();
    await expect(o.c.grantServiceAccount(made.id, c2, "read")).rejects.toThrow(/changed/);
    sql(`UPDATE account SET public_key = '${kept!.public_key}' WHERE id = '${made.id}'`);

    // taking a vault away rotates its key: the service account cannot open what is written after
    const genBefore = sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${b}'`)[0]!.key_gen;
    await o.c.revokeServiceVault(made.id, b);
    expect(sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${b}'`)[0]!.key_gen).toBe(genBefore + 1);
    await sa.reloadVaults();
    expect(sa.vaults().map((v) => v.id)).toEqual([a]);

    // a service account may not be made an owner, and only its owner may add it to a vault
    expect(await status(o.c.setVaultMemberRole(a, made.id, "owner"))).toBe(409);
    const stranger = await account("x");
    const sv = await stranger.c.createSharedVault();
    const code = `${made.id}.${list[0]!.public_key}`;
    expect(await status(stranger.c.addVaultMember(sv, code, "read"))).toBe(404);

    // a wrong token: same id, another secret
    const forged = "capsa_" + Buffer.from(JSON.stringify({ v: 1, s: baseUrl, a: made.id, k: Buffer.alloc(32, 7).toString("base64url") })).toString("base64url");
    expect(await status(new CapClient(baseUrl).loginService(forged))).toBe(401);

    // expired: new sign-ins and the open session both end
    sql(`UPDATE account SET service_expires_at = ${Date.now() - 1000} WHERE id = '${made.id}'`);
    expect(await status(sa.sync())).toBe(401);
    expect(await status(new CapClient(baseUrl).loginService(made.token))).toBe(401);

    // delete: rotates every vault it held, then the row, its sessions and memberships go
    sql(`UPDATE account SET service_expires_at = ${Date.now() + 86400_000} WHERE id = '${made.id}'`);
    const genA = sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${a}'`)[0]!.key_gen;
    await o.c.deleteServiceAccount(made.id);
    expect(sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${a}'`)[0]!.key_gen).toBe(genA + 1);
    expect(sql(`SELECT id FROM account WHERE id = '${made.id}'`)).toHaveLength(0);
    expect(sql(`SELECT 1 FROM vault_member WHERE account_id = '${made.id}'`)).toHaveLength(0);
    expect(await status(new CapClient(baseUrl).loginService(made.token))).toBe(401);
    list = await o.c.serviceAccounts();
    expect(list).toHaveLength(0);
  });

  it("#1818: is made with an X-Wing key; its vault keys are sealed x2. (made and granted) and the token opens them", async () => {
    const o = await account("pq");
    const a = await o.c.createSharedVault();
    const b = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "in a" }, a);
    await o.c.putItem(newId(), 0, { title: "in b" }, b);
    const made = await o.c.createServiceAccount("pq", o.email, pw, { vaults: [{ vaultId: a, role: "read" }] });
    const row = sql<{ p2: string | null; w2: string | null }>(`SELECT public_key_v2 AS p2, wrapped_private_key_v2 AS w2 FROM account WHERE id = '${made.id}'`)[0]!;
    expect(row.p2).toHaveLength(1622);
    expect(row.w2).toBeNull(); // the seed comes from the token, never stored
    const seal = (v: string) => sql<{ w: string }>(`SELECT wrapped_vault_key AS w FROM vault_member WHERE vault_id = '${v}' AND account_id = '${made.id}'`)[0]!.w;
    expect(seal(a).startsWith("x2.")).toBe(true);
    expect((await o.c.serviceAccounts())[0]).toMatchObject({ id: made.id, pq: true });

    // a later grant seals with v2 to the key the owner kept, not the one the server lists
    await o.c.grantServiceAccount(made.id, b, "read");
    expect(seal(b).startsWith("x2.")).toBe(true);
    const sa = new CapClient(baseUrl);
    await sa.loginService(made.token);
    expect(await titles(sa, a)).toEqual(["in a"]);
    expect(await titles(sa, b)).toEqual(["in b"]);

    // the roster pins its v2 key: a rotation (a member leaves) seals it with v2 again
    const p = await account("pqm");
    await o.c.addVaultMember(a, await p.c.myContactCode(), "read");
    await o.c.removeVaultMember(a, p.c.accountId!);
    expect(seal(a).startsWith("x2.")).toBe(true);
    await sa.reloadVaults();
    expect(await titles(sa, a)).toEqual(["in a"]);

    // a swapped X-Wing key on the server: the token refuses to sign in
    sql(`UPDATE account SET public_key_v2 = '${"B".repeat(1622)}' WHERE id = '${made.id}'`);
    await expect(new CapClient(baseUrl).loginService(made.token)).rejects.toThrow(/post-quantum key/);
    sql(`UPDATE account SET public_key_v2 = '${row.p2}' WHERE id = '${made.id}'`);

    // an "x2." seal for a service account without an X-Wing key on file is refused (it could not open it)
    const sa2 = await newServiceAccount(baseUrl);
    const c = o.c as unknown as { need(): { vk: Uint8Array }; sharedVault(id: string): { key: Uint8Array; keyGen?: number }; authKeyOf(e: string, p: string): Promise<Uint8Array> };
    const call = (o.c as unknown as { call(m: string, p: string, b?: unknown): Promise<unknown> }).call.bind(o.c);
    expect(
      await status(
        call("POST", "/api/service-accounts", {
          account_id: sa2.accountId,
          name: "half",
          public_key: toB64url(sa2.keys.publicKey),
          key_seal: await wrap(c.need().vk, sa2.keys.publicKey, `cap/v1/sa-pub|${sa2.accountId}`),
          ak: toB64url(sa2.keys.ak),
          owner_ak: toB64url(await c.authKeyOf(o.email, pw)),
          grants: [{ vault_id: b, role: "read", key_gen: c.sharedVault(b).keyGen ?? 0, wrapped_vault_key: await sealVaultKeyV2(sa2.keys.publicKeyV2, c.sharedVault(b).key, b, sa2.accountId) }],
        }),
      ),
    ).toBe(400);
  });

  it("needs the master password, an owned vault and its current key; ends with its owner", async () => {
    const o = await account("guard");
    const v = await o.c.createSharedVault();
    expect(await status(o.c.createServiceAccount("x", o.email, "wrong password, long enough to pass", { vaults: [{ vaultId: v, role: "read" }] }))).toBe(403);
    // a vault the caller only reads cannot be given away
    const p = await account("peer");
    const pv = await p.c.createSharedVault();
    await p.c.addVaultMember(pv, await o.c.myContactCode(), "read");
    await o.c.reloadVaults();
    await expect(o.c.createServiceAccount("x", o.email, pw, { vaults: [{ vaultId: pv, role: "read" }] })).rejects.toThrow(/owner/);

    const made = await o.c.createServiceAccount("ci", o.email, pw, { vaults: [{ vaultId: v, role: "write" }] });
    const sa = new CapClient(baseUrl);
    await sa.loginService(made.token);
    // the owner can still be deleted (its own service accounts do not block it) and takes them along
    await o.c.deleteAccount(o.email, pw, o.email);
    expect(sql(`SELECT id FROM account WHERE id = '${made.id}'`)).toHaveLength(0);
    expect(await status(sa.sync())).toBe(401);
  });
});
