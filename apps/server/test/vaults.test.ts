// Vaults (v0.6): key pair on first unlock, personal and shared vaults, and the
// server refusing every read and write by an account that is not a member.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, DEFAULT_KDF, type ItemBody, fromB64url, generateAccountKeyPair, newId, newSalt, newVaultKey, toB64url, wrap } from "@cap/core";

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

const api = (token: string, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
  fetch(baseUrl + path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const pw = "vault test master password, long enough";

async function account(tag: string) {
  const email = `vault-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

describe("vaults", () => {
  it("creates the key pair on first unlock; the server holds only the public key and a wrapped private key", async () => {
    const { c, email } = await account("a");
    const id = c.accountId!;
    const [row] = sql<{ public_key: string; wrapped_private_key: string }>(
      `SELECT public_key, wrapped_private_key FROM account WHERE id = '${id}'`,
    );
    expect(fromB64url(row!.public_key)).toHaveLength(32);
    // version ∥ nonce ∥ AES-GCM(48-byte PKCS#8) ∥ tag — ciphertext, not a raw key
    expect(fromB64url(row!.wrapped_private_key)).toHaveLength(1 + 12 + 48 + 16);
    expect(sql(`SELECT vault_id, role, wrapped_vault_key FROM vault_member WHERE account_id = '${id}'`)).toEqual([
      { vault_id: id, role: "owner", wrapped_vault_key: null },
    ]);
    expect(c.vaults()).toEqual([{ id, kind: "personal", role: "owner" }]);

    // a second device unlocks with the same pair, it is not replaced
    const d = new CapClient(baseUrl, c.token);
    await d.unlock(email, pw);
    const [again] = sql<{ public_key: string }>(`SELECT public_key FROM account WHERE id = '${id}'`);
    expect(again!.public_key).toBe(row!.public_key);

    // the key pair is set once: a session token cannot swap it (d's unlock renewed the shared token: ASVS V7.2.4)
    const kp = await generateAccountKeyPair();
    const r = await api(d.token!, "PUT", "/api/account/keys", { public_key: toB64url(kp.publicKey), wrapped_private_key: row!.wrapped_private_key });
    expect(r.status).toBe(409);
  });

  it("personal and shared vaults: items sync with their vault id and decrypt on another device", async () => {
    const { c, email } = await account("b");
    const personal = newId();
    await c.putItem(personal, 0, { title: "personal item" } satisfies ItemBody);
    const shared = await c.createSharedVault();
    const inShared = newId();
    expect(await c.putItem(inShared, 0, { title: "shared item" }, shared)).toBe(1);
    expect(await c.putItem(inShared, 1, { title: "shared item v2" }, shared)).toBe(2);

    const d = new CapClient(baseUrl);
    await d.login(email, pw);
    expect(d.vaults().map((v) => [v.kind, v.role])).toEqual([["personal", "owner"], ["shared", "owner"]]);
    const s = await d.sync();
    expect(s.items.map((i) => [i.vault_id, i.id, i.body?.title]).sort()).toEqual(
      [[c.accountId, personal, "personal item"], [shared, inShared, "shared item v2"]].sort(),
    );
    expect(Object.keys(s.cursors).sort()).toEqual([c.accountId!, shared].sort());
    // incremental: only the change, from the right vault
    await d.deleteItem(inShared, 2, shared);
    const s2 = await c.sync(s.cursors);
    expect(s2.items).toMatchObject([{ vault_id: shared, id: inShared, deleted: true, body: null }]);
    // an older client that knows nothing of vaults still gets its personal vault
    const old = await api(c.token!, "GET", "/api/sync?since=0");
    expect(((await old.json()) as { items: { id: string }[] }).items.map((i) => i.id)).toEqual([personal]);
  });

  it("refuses reads and writes by an account that is not a member", async () => {
    const a = await account("owner");
    const b = await account("other");
    const itemId = newId();
    await a.c.putItem(itemId, 0, { title: "a's secret" });
    const shared = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "a's shared secret" }, shared);

    for (const vault of [a.c.accountId!, shared]) {
      const q = `vault=${encodeURIComponent(vault)}`;
      const sync = await api(b.c.token!, "GET", `/api/sync?since=0&${q}`);
      expect(sync.status).toBe(404);
      const body = { wrapped_ik: "AQ" + "A".repeat(60), body: "AQ" + "A".repeat(60) };
      expect((await api(b.c.token!, "PUT", `/api/items/${itemId}?${q}`, body, { "if-match": "1" })).status).toBe(404);
      expect((await api(b.c.token!, "PUT", `/api/items/${newId()}?${q}`, body, { "if-match": "0" })).status).toBe(404);
      expect((await api(b.c.token!, "DELETE", `/api/items/${itemId}?${q}`, undefined, { "if-match": "1" })).status).toBe(404);
    }
    // a vault that does not exist looks the same
    expect((await api(b.c.token!, "GET", `/api/sync?since=0&vault=${newId()}`)).status).toBe(404);
    expect((await api(b.c.token!, "GET", "/api/sync?since=0&vault=bad!")).status).toBe(400);
    // b sees only its own (empty) vault, and a's items are untouched
    expect((await b.c.sync()).items).toEqual([]);
    expect((await a.c.sync()).items.map((i) => i.body?.title).sort()).toEqual(["a's secret", "a's shared secret"]);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE account_id = '${b.c.accountId}' AND kind = 'vault_denied'`)[0]!.n).toBeGreaterThanOrEqual(7);
  });

  it("refuses vault ids that collide with an account or another vault", async () => {
    const a = await account("ids");
    const b = await account("ids2");
    const sealed = `${"A".repeat(43)}.${"AQ" + "A".repeat(60)}`;
    // a shared vault may not take an account's id (its personal vault)
    expect((await api(a.c.token!, "POST", "/api/vaults", { vault_id: b.c.accountId, wrapped_vault_key: sealed })).status).toBe(409);
    const shared = await a.c.createSharedVault();
    expect((await api(b.c.token!, "POST", "/api/vaults", { vault_id: shared, wrapped_vault_key: sealed })).status).toBe(409);
    // and nobody can register an account whose id is an existing vault (it would become that vault's owner)
    const raw = await fetch(`${baseUrl}/api/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        account_id: shared,
        email: `steal-${Date.now()}@example.test`,
        salt: toB64url(newSalt()),
        kdf: DEFAULT_KDF,
        ak: toB64url(newVaultKey()),
        wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "x"),
      }),
    });
    expect(raw.status).toBe(409);
    expect(sql(`SELECT account_id FROM vault_member WHERE vault_id = '${shared}'`)).toEqual([{ account_id: a.c.accountId }]);
  });

  it("refuses to unlock when the server hands out a public key that is not the account's", async () => {
    const { c, email } = await account("swap");
    const other = await generateAccountKeyPair();
    sql(`UPDATE account SET public_key = '${toB64url(other.publicKey)}' WHERE id = '${c.accountId}'`);
    const d = new CapClient(baseUrl);
    await expect(d.login(email, pw)).rejects.toThrow(/public key/);
    expect(() => d.vaults()).toThrow("vault is locked");
  });
});
