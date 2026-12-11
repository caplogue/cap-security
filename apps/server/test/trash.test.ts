// v0.29: the trash. Deleting from the app moves an item to the trash for 30 days;
// old clients (sync without ?trash=1) see it as deleted; restore and writes take
// it out; the daily cron wipes it after 30 days; key rotation re-wraps it too.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "trash test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function account(tag: string) {
  const email = `trash-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

type Row = { id: string; deleted: boolean; trashed?: boolean; body: string | null; wrapped_ik: string | null };
const rawSync = async (c: CapClient, vault: string, trash: boolean) =>
  ((await (await fetch(`${baseUrl}/api/sync?since=0&vault=${vault}${trash ? "&trash=1" : ""}`, { headers: { authorization: `Bearer ${c.token}` } })).json()) as { items: Row[] })
    .items;

const statusOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
};

describe("trash", () => {
  it("trash hides the item from old clients, keeps it for new ones, and restores", async () => {
    const { c } = await account("a");
    const vault = c.accountId!;
    const id = newId();
    expect(await c.putItem(id, 0, { title: "bank" })).toBe(1);
    expect(await statusOf(c.trashItem(id, 5, { title: "bank" }))).toBe(409);
    expect(await c.trashItem(id, 1, { title: "bank" })).toBe(2);
    // a second trash of the same item is a conflict
    expect(await statusOf(c.trashItem(id, 2, { title: "bank" }))).toBe(409);

    const old = (await rawSync(c, vault, false)).find((r) => r.id === id)!;
    expect(old).toMatchObject({ deleted: true, body: null, wrapped_ik: null });
    expect(old.trashed).toBeUndefined();
    const neu = (await rawSync(c, vault, true)).find((r) => r.id === id)!;
    expect(neu).toMatchObject({ deleted: false, trashed: true });
    expect(neu.body).toBeTruthy();

    const s = (await c.sync()).items.find((i) => i.id === id)!;
    expect(s).toMatchObject({ deleted: true, trashed: true, revision: 2 });
    expect(s.body?.title).toBe("bank");

    expect(await c.restoreItem(id, 2, { title: "bank" })).toBe(3);
    expect(await statusOf(c.restoreItem(id, 3, { title: "bank" }))).toBe(409);
    const back = (await c.sync()).items.find((i) => i.id === id)!;
    expect(back).toMatchObject({ deleted: false, revision: 3 });
    expect(back.trashed).toBeUndefined();
    expect(sql<{ k: string }>(`SELECT kind AS k FROM audit WHERE account_id = '${vault}' AND kind LIKE 'item_%' ORDER BY id`).map((r) => r.k)).toEqual([
      "item_put",
      "item_trash",
      "item_restore",
    ]);
  });

  it("writing a trashed item takes it out; deleting it for good works from the trash", async () => {
    const { c } = await account("b");
    const [x, y] = [newId(), newId()];
    await c.putItem(x, 0, { title: "x" });
    await c.putItem(y, 0, { title: "y" });
    await c.trashItem(x, 1, { title: "x" });
    await c.trashItem(y, 1, { title: "y" });
    expect(await c.putItem(x, 2, { title: "x2" })).toBe(3);
    expect(sql<{ t: number | null }>(`SELECT trashed_at AS t FROM item WHERE id = '${x}'`)).toEqual([{ t: null }]);
    expect(await c.deleteItem(y, 2)).toBe(3);
    const items = (await c.sync()).items;
    expect(items.find((i) => i.id === x)).toMatchObject({ deleted: false });
    expect(items.find((i) => i.id === y)).toMatchObject({ deleted: true, body: null });
    expect(items.find((i) => i.id === y)!.trashed).toBeUndefined();
  });

  it("監査 T-09: only an item in the trash can be deleted for good; the client moves it there first", async () => {
    const { c } = await account("t09");
    const vault = c.accountId!;
    const id = newId();
    await c.putItem(id, 0, { title: "live" });
    // the raw DELETE of a live item is refused and nothing changes
    const raw = await fetch(`${baseUrl}/api/items/${id}?vault=${vault}`, { method: "DELETE", headers: { authorization: `Bearer ${c.token}`, "if-match": "1" } });
    expect(raw.status).toBe(409);
    expect(await raw.json()).toMatchObject({ error: "trash first", revision: 1 });
    expect(sql<{ d: number | null; b: string | null }>(`SELECT deleted_at AS d, body AS b FROM item WHERE id = '${id}'`)[0]).toMatchObject({ d: null });
    expect((await c.sync()).items.find((i) => i.id === id)).toMatchObject({ deleted: false, revision: 1 });
    // core's deleteItem goes through the trash: revision 1 → 2 (trash) → 3 (deleted)
    expect(await c.deleteItem(id, 1)).toBe(3);
    expect((await c.sync()).items.find((i) => i.id === id)).toMatchObject({ deleted: true, body: null });
    expect(sql<{ k: string }>(`SELECT kind AS k FROM audit WHERE account_id = '${vault}' AND kind LIKE 'item_%' ORDER BY id`).map((r) => r.k)).toEqual([
      "item_put",
      "item_trash",
      "item_delete",
    ]);
    // a stale revision is still a conflict, not a silent trash
    const other = newId();
    await c.putItem(other, 0, { title: "a" });
    await c.putItem(other, 1, { title: "b" });
    expect(await statusOf(c.deleteItem(other, 1))).toBe(409);
    expect((await c.sync()).items.find((i) => i.id === other)).toMatchObject({ deleted: false, revision: 2 });
  });

  it("監査 T-09: more than 60 moves to the trash or deletes a minute are refused (429)", async () => {
    const { c } = await account("rate");
    const vault = c.accountId!;
    // 59 counted already: the 60th passes, the 61st does not
    sql(`INSERT INTO login_limit (key, window_start, failures) VALUES ('del:${vault}', ${Date.now()}, 59)`);
    const [a, b] = [newId(), newId()];
    await c.putItem(a, 0, { title: "a" });
    await c.putItem(b, 0, { title: "b" });
    expect(await c.trashItem(a, 1, { title: "a" })).toBe(2);
    expect(await statusOf(c.trashItem(b, 1, { title: "b" }))).toBe(429);
    expect(await statusOf(c.deleteItem(a, 2))).toBe(429);
    expect((await c.sync()).items.find((i) => i.id === a)).toMatchObject({ trashed: true });
    // after the minute, deleting works again
    sql(`UPDATE login_limit SET window_start = window_start - 60000 WHERE key = 'del:${vault}'`);
    expect(await c.deleteItem(a, 2)).toBe(3);
  });

  it("the daily cron wipes items trashed more than 30 days ago", async () => {
    const { c } = await account("c");
    const [old, fresh] = [newId(), newId()];
    await c.putItem(old, 0, { title: "old" });
    await c.putItem(fresh, 0, { title: "fresh" });
    await c.trashItem(old, 1, { title: "old" });
    await c.trashItem(fresh, 1, { title: "fresh" });
    sql(`UPDATE item SET trashed_at = ${Date.now() - 31 * 24 * 3600_000} WHERE id = '${old}'`);
    expect((await fetch(`${baseUrl}/__scheduled?cron=0+18+*+*+*`)).ok).toBe(true);
    // the purge runs in waitUntil: wait for it
    const read = () =>
      sql<{ id: string; t: number | null; d: number | null; b: string | null }>(
        `SELECT id, trashed_at AS t, deleted_at AS d, body AS b FROM item WHERE id IN ('${old}', '${fresh}')`,
      );
    let rows = read();
    for (let i = 0; i < 20 && rows.find((r) => r.id === old)!.d === null; i++) {
      await new Promise((r) => setTimeout(r, 300));
      rows = read();
    }
    expect(rows.find((r) => r.id === old)).toMatchObject({ t: null, b: null });
    expect(rows.find((r) => r.id === old)!.d).toBeTypeOf("number");
    expect(rows.find((r) => r.id === fresh)).toMatchObject({ d: null });
    expect(rows.find((r) => r.id === fresh)!.t).toBeTypeOf("number");
    // the wipe moved the sync cursor, so other devices learn of it
    const s = (await c.sync()).items;
    expect(s.find((i) => i.id === old)).toMatchObject({ deleted: true, body: null });
    expect(s.find((i) => i.id === fresh)).toMatchObject({ trashed: true });
  });

  it("removing a member re-wraps trashed items too, so they can still be restored", async () => {
    const a = await account("owner");
    const b = await account("member");
    const vault = await a.c.createSharedVault();
    const id = newId();
    await a.c.putItem(id, 0, { title: "shared" }, vault);
    await a.c.trashItem(id, 1, { title: "shared" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "write");
    await a.c.removeVaultMember(vault, b.c.accountId!);
    const fresh = new CapClient(baseUrl);
    await fresh.login(a.email, pw);
    const it = (await fresh.sync()).items.find((i) => i.id === id)!;
    expect(it).toMatchObject({ trashed: true });
    expect(it.body?.title).toBe("shared");
    await fresh.restoreItem(id, it.revision, it.body, vault);
    expect((await fresh.sync()).items.find((i) => i.id === id)).toMatchObject({ deleted: false });
  });
});
