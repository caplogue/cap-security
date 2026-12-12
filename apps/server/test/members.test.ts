// Shared vault members (v0.8): add by contact code after a fingerprint check,
// role changes, and removal that rotates the vault key and re-wraps every item
// key in one transaction (or not at all).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, LABEL, keyFingerprint, fromB64url, generateAccountKeyPair, newId, toB64url, unwrap } from "@cap/core";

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

const pw = "members test master password, long enough";

async function account(tag: string) {
  const email = `members-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

/** The shared vault key a client holds (tests only: reaches into its memory). */
const keyOf = (c: CapClient, vaultId: string): Uint8Array =>
  Uint8Array.from((c as unknown as { keys: { vaults: Map<string, { key: Uint8Array }> } }).keys.vaults.get(vaultId)!.key);

const titles = async (c: CapClient, vaultId: string) =>
  (await c.sync()).items.filter((i) => i.vault_id === vaultId && !i.deleted).map((i) => i.body?.title).sort();

describe("shared vault members", () => {
  it("fingerprints are six groups of five digits, the same on both sides, and differ per key", async () => {
    const a = await account("fp");
    const b = await account("fp2");
    const fp = await b.c.myFingerprint();
    expect(fp).toMatch(/^\d{5}( \d{5}){5}$/);
    const preview = await a.c.previewContact(await b.c.myContactCode());
    expect(preview).toMatchObject({ accountId: b.c.accountId, email: b.email, fingerprint: fp });
    expect(await a.c.myFingerprint()).not.toBe(fp);
    // a code with another key is refused by the server (no email leaks for it)
    const other = await generateAccountKeyPair();
    await expect(a.c.previewContact(`${b.c.accountId}.${toB64url(other.publicKey)}`)).rejects.toMatchObject({ status: 404 });
    expect(await keyFingerprint(other.publicKey)).not.toBe(fp);
  });

  it("an owner adds members by contact code; they open the vault, read and write by role", async () => {
    const a = await account("own");
    const b = await account("writer");
    const r = await account("reader");
    const vault = await a.c.createSharedVault();
    const first = newId();
    await a.c.putItem(first, 0, { title: "team wifi" }, vault);

    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await r.c.myContactCode(1), "read");
    // the server holds a sealed key per member, never the key itself
    const rows = sql<{ account_id: string; role: string; wrapped_vault_key: string }>(
      `SELECT account_id, role, wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' ORDER BY created_at`,
    );
    expect(rows.map((x) => [x.account_id, x.role])).toEqual([
      [a.c.accountId, "owner"],
      [b.c.accountId, "write"],
      [r.c.accountId, "read"],
    ]);
    // v1 codes seal with X25519; the owner's own seal is X-Wing once it has that key (#1811)
    expect(rows.every((x) => /^[A-Za-z0-9_-]{43}\./.test(x.wrapped_vault_key) || (x.account_id === a.c.accountId && x.wrapped_vault_key.startsWith("x2.")))).toBe(true);

    await b.c.reloadVaults();
    await r.c.reloadVaults();
    expect(b.c.vaults().find((v) => v.id === vault)).toEqual({ id: vault, kind: "shared", role: "write" });
    expect(await titles(b.c, vault)).toEqual(["team wifi"]);
    await b.c.putItem(newId(), 0, { title: "printer" }, vault);
    expect(await titles(r.c, vault)).toEqual(["printer", "team wifi"]);
    await expect(r.c.putItem(newId(), 0, { title: "nope" }, vault)).rejects.toMatchObject({ status: 403 });

    // every member sees the list with fingerprints that match each member's own
    const list = await r.c.vaultMembers(vault);
    expect(list.map((m) => [m.email, m.role])).toEqual([[a.email, "owner"], [b.email, "write"], [r.email, "read"]]);
    expect(list[1]!.fingerprint).toBe(await b.c.myFingerprint());

    // only owners change members; a non-member sees nothing
    expect((await api(b.c.token!, "POST", `/api/vaults/${vault}/members`, {})).status).toBe(403);
    await expect(b.c.removeVaultMember(vault, r.c.accountId!)).rejects.toMatchObject({ status: 403 });
    const x = await account("outsider");
    expect((await api(x.c.token!, "GET", `/api/vaults/${vault}/members`)).status).toBe(404);
    expect((await api(x.c.token!, "POST", `/api/vaults/${vault}/members`, {})).status).toBe(404);
    // a code whose key is not the account's is refused
    const other = await generateAccountKeyPair();
    await expect(a.c.addVaultMember(vault, `${x.c.accountId}.${toB64url(other.publicKey)}`, "read")).rejects.toMatchObject({ status: 404 });
    // the personal vault has no members to manage
    expect((await api(a.c.token!, "GET", `/api/vaults/${a.c.accountId}/members`)).status).toBe(200);
    expect((await api(a.c.token!, "POST", `/api/vaults/${a.c.accountId}/members`, {})).status).toBe(400);
  });

  it("role changes: promote, demote, and the last owner cannot step down", async () => {
    const a = await account("role");
    const b = await account("role2");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "read");
    await expect(a.c.setVaultMemberRole(vault, a.c.accountId!, "write")).rejects.toMatchObject({ status: 409 });
    await a.c.setVaultMemberRole(vault, b.c.accountId!, "owner");
    await a.c.setVaultMemberRole(vault, a.c.accountId!, "read"); // b is an owner now
    expect(sql<{ account_id: string; role: string }>(`SELECT account_id, role FROM vault_member WHERE vault_id = '${vault}' ORDER BY created_at`)).toEqual([
      { account_id: a.c.accountId, role: "read" },
      { account_id: b.c.accountId, role: "owner" },
    ]);
    await expect(a.c.setVaultMemberRole(vault, a.c.accountId!, "owner")).rejects.toMatchObject({ status: 403 });
  });

  it("removing a member rotates the vault key and re-wraps every item key; the removed key opens nothing new", async () => {
    const a = await account("rot");
    const b = await account("rot-gone");
    const c = await account("rot-stays");
    const vault = await a.c.createSharedVault();
    const ids = [newId(), newId(), newId()];
    for (const [i, id] of ids.entries()) await a.c.putItem(id, 0, { title: `item ${i}` }, vault);
    await a.c.deleteItem(ids[2]!, 1, vault); // a tombstone stays a tombstone
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "write");
    await b.c.reloadVaults();
    await c.c.reloadVaults();
    const oldKey = keyOf(b.c, vault);
    const before = sql<{ id: string; wrapped_ik: string }>(`SELECT id, wrapped_ik FROM item WHERE vault_id = '${vault}' AND deleted_at IS NULL`);

    await a.c.removeVaultMember(vault, b.c.accountId!);

    expect(sql(`SELECT key_gen FROM vault WHERE id = '${vault}'`)).toEqual([{ key_gen: 1 }]);
    expect(sql<{ account_id: string }>(`SELECT account_id FROM vault_member WHERE vault_id = '${vault}' ORDER BY created_at`).map((m) => m.account_id)).toEqual([
      a.c.accountId,
      c.c.accountId,
    ]);
    const after = sql<{ id: string; wrapped_ik: string }>(`SELECT id, wrapped_ik FROM item WHERE vault_id = '${vault}' AND deleted_at IS NULL`);
    expect(after.map((r) => r.id).sort()).toEqual(before.map((r) => r.id).sort());
    for (const row of after) {
      expect(before.find((x) => x.id === row.id)!.wrapped_ik).not.toBe(row.wrapped_ik);
      // the removed member's old key does not open the new item keys
      await expect(unwrap(oldKey, row.wrapped_ik, LABEL.ikAad(row.id))).rejects.toThrow();
    }
    // the removed member is out; the rest open everything with the new key, on a fresh device too
    expect((await api(b.c.token!, "GET", `/api/sync?since=0&vault=${vault}`)).status).toBe(404);
    await b.c.reloadVaults();
    expect(b.c.vaults().some((v) => v.id === vault)).toBe(false);
    expect(await titles(a.c, vault)).toEqual(["item 0", "item 1"]);
    const fresh = new CapClient(baseUrl);
    await fresh.login(c.email, pw);
    expect(await titles(fresh, vault)).toEqual(["item 0", "item 1"]);
    expect(fromB64url(sql<{ w: string }>(`SELECT wrapped_vault_key AS w FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${c.c.accountId}'`)[0]!.w.split(".")[0]!)).toHaveLength(32);

    // c still holds the old key in memory: the server refuses a write made with it,
    // and the client reloads the key and writes again by itself
    const stale = await api(c.c.token!, "PUT", `/api/items/${newId()}?vault=${vault}`, { wrapped_ik: "AQ" + "A".repeat(60), body: "AQ" + "A".repeat(60) }, { "if-match": "0" });
    expect(stale.status).toBe(409);
    expect(await stale.json()).toMatchObject({ error: "vault key changed", key_gen: 1 });
    await c.c.putItem(newId(), 0, { title: "written after the rotation" }, vault);
    expect(await titles(fresh, vault)).toEqual(["item 0", "item 1", "written after the rotation"]);
  });

  it("one item this device cannot decrypt does not hide the others", async () => {
    const a = await account("unreadable");
    const good = newId();
    const bad = newId();
    await a.c.putItem(good, 0, { title: "good" });
    await a.c.putItem(bad, 0, { title: "bad" });
    // the bad item ends up under a key that is not its own
    sql(`UPDATE item SET wrapped_ik = (SELECT wrapped_ik FROM item WHERE id = '${good}') WHERE id = '${bad}'`);
    const s = await a.c.sync();
    expect(s.items.map((i) => i.body?.title)).toEqual(["good"]);
    expect(s.unreadable.map((u) => u.id)).toEqual([bad]);
  });

  it("a rotation that does not cover the vault as it is now changes nothing", async () => {
    const a = await account("guard");
    const b = await account("guard2");
    const vault = await a.c.createSharedVault();
    const one = newId();
    await a.c.putItem(one, 0, { title: "one" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    const sealedSelf = sql<{ w: string }>(`SELECT wrapped_vault_key AS w FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${a.c.accountId}'`)[0]!.w;
    const ik = sql<{ w: string }>(`SELECT wrapped_ik AS w FROM item WHERE vault_id = '${vault}'`)[0]!.w;
    const del = (body: unknown) => api(a.c.token!, "DELETE", `/api/vaults/${vault}/members/${b.c.accountId}`, body);
    const snapshot = () => [sql(`SELECT * FROM vault_member WHERE vault_id = '${vault}' ORDER BY account_id`), sql(`SELECT * FROM item WHERE vault_id = '${vault}'`), sql(`SELECT key_gen FROM vault WHERE id = '${vault}'`)];
    const start = snapshot();

    // no rotation at all
    expect((await del(undefined)).status).toBe(400);
    // an item missing (one written meanwhile would be left under the old key)
    expect((await del({ key_gen: 0, members: { [a.c.accountId!]: sealedSelf }, items: [] })).status).toBe(409);
    // a stale revision
    expect((await del({ key_gen: 0, members: { [a.c.accountId!]: sealedSelf }, items: [{ id: one, revision: 7, wrapped_ik: ik }] })).status).toBe(409);
    // a remaining member left without a key
    expect((await del({ key_gen: 0, members: {}, items: [{ id: one, revision: 1, wrapped_ik: ik }] })).status).toBe(409);
    // the old key generation
    expect((await del({ key_gen: 5, members: { [a.c.accountId!]: sealedSelf }, items: [{ id: one, revision: 1, wrapped_ik: ik }] })).status).toBe(409);
    // the removed member given the new key
    expect((await del({ key_gen: 0, members: { [a.c.accountId!]: sealedSelf, [b.c.accountId!]: sealedSelf }, items: [{ id: one, revision: 1, wrapped_ik: ik }] })).status).toBe(400);
    // the same item twice (it would stand in for one left out)
    expect((await del({ key_gen: 0, members: { [a.c.accountId!]: sealedSelf }, items: [{ id: one, revision: 1, wrapped_ik: ik }, { id: one, revision: 1, wrapped_ik: ik }] })).status).toBe(400);
    // an owner cannot remove themselves
    expect((await api(a.c.token!, "DELETE", `/api/vaults/${vault}/members/${a.c.accountId}`, { key_gen: 0, members: {}, items: [] })).status).toBe(400);
    expect(snapshot()).toEqual(start);

    // the client retries on its own when the vault changes between its read and its write
    await b.c.reloadVaults();
    await b.c.putItem(newId(), 0, { title: "two" }, vault);
    await a.c.removeVaultMember(vault, b.c.accountId!);
    expect(await titles(a.c, vault)).toEqual(["one", "two"]);
  });

  it("adding with a key from before a rotation is refused, and the client re-seals the current key", async () => {
    const a = await account("stale-add");
    const b = await account("stale-add2");
    const c = await account("stale-add3");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "owner");
    await b.c.reloadVaults();
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "read");
    await b.c.removeVaultMember(vault, c.c.accountId!); // rotates; a still holds key_gen 0
    const raw = await api(a.c.token!, "POST", `/api/vaults/${vault}/members`, {
      account_id: c.c.accountId,
      public_key: (await c.c.myContactCode(1)).split(".")[1],
      role: "read",
      key_gen: 0,
      wrapped_vault_key: `${"A".repeat(43)}.${"AQ" + "A".repeat(60)}`,
    });
    expect(raw.status).toBe(409);
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "read");
    await a.c.putItem(newId(), 0, { title: "after re-adding" }, vault);
    await c.c.reloadVaults();
    expect(await titles(c.c, vault)).toEqual(["after re-adding"]);
  });
});
