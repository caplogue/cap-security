// 監査 T-09: earlier versions of an item (item_history). A PUT keeps the version it overwrites;
// 10 per item, 30 days; deleting for good or a key rotation drops them.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "history test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function account(tag: string) {
  const email = `hist-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const statusOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
};

describe("item history", () => {
  it("a write keeps the version it overwrote; going back writes it as the newest", async () => {
    const { c } = await account("a");
    const id = newId();
    await c.putItem(id, 0, { title: "bank", password: "one" });
    expect(await c.itemHistory(id)).toEqual([]);
    await c.putItem(id, 1, { title: "bank", password: "two" });
    await c.putItem(id, 2, { title: "bank", password: "three" });
    const h = await c.itemHistory<{ password: string }>(id);
    expect(h.map((x) => [x.revision, x.body.password])).toEqual([
      [2, "two"],
      [1, "one"],
    ]);
    expect(typeof h[0]!.savedAt).toBe("number");
    // a refused write (stale revision) copies nothing
    expect(await statusOf(c.putItem(id, 1, { title: "bank", password: "lost" }))).toBe(409);
    expect((await c.itemHistory(id)).length).toBe(2);
    // back to "one": it becomes revision 4, and "three" is kept
    expect(await c.putItem(id, 3, h[1]!.body)).toBe(4);
    const now = (await c.sync()).items.find((i) => i.id === id)!;
    expect(now.body?.password).toBe("one");
    expect((await c.itemHistory<{ password: string }>(id)).map((x) => x.body.password)).toEqual(["three", "two", "one"]);
    // the server keeps ciphertext only
    expect(JSON.stringify(sql(`SELECT * FROM item_history WHERE id = '${id}'`))).not.toContain("three");
    // someone else cannot read it
    const other = await account("other");
    const r = await fetch(`${baseUrl}/api/items/${id}/history?vault=${c.accountId}`, { headers: { authorization: `Bearer ${other.c.token}` } });
    expect([403, 404]).toContain(r.status);
    expect(await r.text()).not.toContain("wrapped_ik");
  });

  it("keeps the newest 10 per item", async () => {
    const { c } = await account("b");
    const id = newId();
    await c.putItem(id, 0, { title: "v1" });
    for (let r = 1; r <= 11; r++) await c.putItem(id, r, { title: `v${r + 1}` });
    const h = await c.itemHistory(id);
    expect(h.length).toBe(10);
    expect(h.map((x) => x.body.title)).toEqual(["v11", "v10", "v9", "v8", "v7", "v6", "v5", "v4", "v3", "v2"]);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM item_history WHERE id = '${id}'`)[0]!.n).toBe(10);
  });

  it("the daily cron drops versions older than 30 days; deleting for good drops them all", async () => {
    const { c } = await account("c");
    const [id, gone] = [newId(), newId()];
    await c.putItem(id, 0, { title: "old" });
    await c.putItem(id, 1, { title: "mid" });
    await c.putItem(id, 2, { title: "new" });
    sql(`UPDATE item_history SET saved_at = ${Date.now() - 31 * 24 * 3600_000} WHERE id = '${id}' AND revision = 1`);
    expect((await fetch(`${baseUrl}/__scheduled?cron=0+18+*+*+*`)).ok).toBe(true);
    const left = () => sql<{ revision: number }>(`SELECT revision FROM item_history WHERE id = '${id}' ORDER BY revision`).map((r) => r.revision);
    // the purge runs in waitUntil: wait for it
    for (let i = 0; i < 20 && left().includes(1); i++) await new Promise((r) => setTimeout(r, 300));
    expect(left()).toEqual([2]);
    expect((await c.itemHistory(id)).map((x) => x.body.title)).toEqual(["mid"]);

    await c.putItem(gone, 0, { title: "a" });
    await c.putItem(gone, 1, { title: "b" });
    expect((await c.itemHistory(gone)).length).toBe(1);
    await c.deleteItem(gone, 2);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM item_history WHERE id = '${gone}'`)[0]!.n).toBe(0);
  });

  it("removing a member of a shared vault drops the versions under the old key", async () => {
    const a = await account("owner");
    const b = await account("member");
    const vault = await a.c.createSharedVault();
    const id = newId();
    await a.c.putItem(id, 0, { title: "s1" }, vault);
    await a.c.putItem(id, 1, { title: "s2" }, vault);
    expect((await a.c.itemHistory(id, vault)).length).toBe(1);
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    await a.c.removeVaultMember(vault, b.c.accountId!);
    // no version under the old key is left (the roster is rewritten after the rotation, under the new key: #1607)
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM item_history WHERE vault_id = '${vault}' AND key_gen < (SELECT key_gen FROM vault WHERE id = '${vault}')`)[0]!.n).toBe(0);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM item_history WHERE vault_id = '${vault}' AND id = '${id}'`)[0]!.n).toBe(0);
    // writes after the rotation keep history again, readable with the new key
    const fresh = new CapClient(baseUrl);
    await fresh.login(a.email, pw);
    const it = (await fresh.sync()).items.find((i) => i.id === id)!;
    await fresh.putItem(id, it.revision, { title: "s3" }, vault);
    expect((await fresh.itemHistory(id, vault)).map((x) => x.body.title)).toEqual(["s2"]);
  });
});
