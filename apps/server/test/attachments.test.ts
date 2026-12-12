// File attachments (v0.13, src/attachments.ts): ciphertext only on the server,
// no count or size limit in the open edition, and removed from R2 with their item or vault.
import { execFileSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient, newId, utf8 } from "@cap/core";

spreadIps();
const baseUrl = inject("baseUrl");
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sqlAt<T>(persist: string, query: string): T[] {
  // A long statement goes through a file: Windows caps the command line at ~32k characters.
  let how = ["--command", query];
  let tmp = "";
  if (query.length > 4000) {
    tmp = join(tmpdir(), `cap-sql-${newId()}.sql`);
    writeFileSync(tmp, query, "utf8");
    how = ["--file", tmp];
  }
  let out: string;
  try {
    out = execFileSync(process.execPath, [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", ...how], {
      cwd: inject("serverDir"),
      env,
      encoding: "utf8",
    });
  } finally {
    if (tmp) rmSync(tmp, { force: true });
  }
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const sql = <T>(q: string) => sqlAt<T>(inject("persist"), q);

/** Is the R2 object there (read straight from the local bucket, not through the API)? */
function r2Has(persist: string, id: string): boolean {
  try {
    execFileSync(process.execPath, [inject("wrangler"), "r2", "object", "get", `cap-security-files/a/${id}`, "--local", "--persist-to", persist, "--pipe"], {
      cwd: inject("serverDir"),
      env,
      stdio: "pipe",
    });
    return true;
  } catch {
    return false;
  }
}

const cron = (url: string) => fetch(`${url}/__scheduled?cron=0+18+*+*+*`);
const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : 0));
const pw = "attachment test master password, long enough";

async function account(url: string, tag: string) {
  const c = new CapClient(url);
  const email = `att-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  await c.login(email, pw);
  return c;
}

describe("self-hosted (CLOUD unset)", () => {
  it("stores only ciphertext, has no count or size limit, and deleting the item removes the R2 object", async () => {
    const a = await account(baseUrl, "self");
    const item = newId();
    // Larger than the 2 MB JSON body limit and than the cloud ceiling would not matter here.
    const big = new Uint8Array(3 * 1024 * 1024).fill(7);
    const ref = await a.uploadAttachment(item, big, "scan.bin", "application/octet-stream");
    const small = await a.uploadAttachment(item, utf8("my recovery codes"), "codes.txt", "text/plain");
    await a.putItem(item, 0, { title: "Bank", attachments: [ref, small] });

    const row = sql<{ size: number; account_id: string }>(`SELECT size, account_id FROM attachment WHERE id = '${small.id}'`)[0]!;
    expect(row).toEqual({ size: utf8("my recovery codes").length + 29, account_id: a.accountId });
    // The server knows neither the name nor the content.
    const dump = JSON.stringify(sql(`SELECT * FROM attachment WHERE item_id = '${item}'`));
    expect(dump).not.toContain("codes.txt");
    expect(r2Has(inject("persist"), small.id)).toBe(true);

    const { items } = await a.sync();
    const got = items.find((i) => i.id === item)!.body!.attachments!;
    expect(got.map((r) => r.name)).toEqual(["scan.bin", "codes.txt"]);
    expect(new TextDecoder().decode(await a.downloadAttachment(got[1]!))).toBe("my recovery codes");
    expect((await a.downloadAttachment(got[0]!)).length).toBe(big.length);

    const plan = await (await fetch(`${baseUrl}/api/plan`, { headers: { authorization: `Bearer ${a.token}` } })).json();
    expect(plan.attachments).toEqual({ count: 2, included: null, extra_jpy_per_month: null });
    expect(plan.limits.attachments).toBeNull(); // Infinity

    await a.deleteItem(item, 1);
    expect(sql(`SELECT id FROM attachment WHERE item_id = '${item}'`)).toEqual([]);
    expect(r2Has(inject("persist"), ref.id)).toBe(false);
    expect(r2Has(inject("persist"), small.id)).toBe(false);
  });

  it("another account cannot read, delete or overwrite an attachment", async () => {
    const a = await account(baseUrl, "own");
    const b = await account(baseUrl, "other");
    const item = newId();
    const ref = await a.uploadAttachment(item, utf8("mine"), "m.txt");
    await a.putItem(item, 0, { title: "x", attachments: [ref] });
    // b names a's personal vault: not a member → 404, without saying whether the file exists.
    const h = { authorization: `Bearer ${b.token}` };
    expect((await fetch(`${baseUrl}/api/attachments/${ref.id}?vault=${a.accountId}`, { headers: h })).status).toBe(404);
    expect((await fetch(`${baseUrl}/api/attachments/${ref.id}?vault=${a.accountId}`, { method: "DELETE", headers: h })).status).toBe(404);
    // Same id in b's own vault: refused, never overwrites a's object.
    const put = await fetch(`${baseUrl}/api/attachments/${ref.id}?item=${newId()}`, {
      method: "PUT",
      headers: { ...h, "content-type": "application/octet-stream" },
      body: new Uint8Array(64),
    });
    expect(put.status).toBe(409);
    expect(new TextDecoder().decode(await a.downloadAttachment(ref))).toBe("mine");
    // ASVS V5.4.1 (#1466): the owner's download is an attachment named by the internal id only
    const got = await fetch(`${baseUrl}/api/attachments/${ref.id}?vault=${a.accountId}`, { headers: { authorization: `Bearer ${a.token}` } });
    expect(got.status).toBe(200);
    expect(got.headers.get("content-disposition")).toBe(`attachment; filename="${ref.id}.bin"`);
    await got.arrayBuffer();
  });

  it("a removed attachment is gone from R2; the sweep removes never-saved uploads and files of vaults that are gone", async () => {
    const a = await account(baseUrl, "sweep");
    const item = newId();
    const keep = await a.uploadAttachment(item, utf8("keep"), "k");
    const drop = await a.uploadAttachment(item, utf8("drop"), "d");
    await a.putItem(item, 0, { title: "x", attachments: [keep, drop] });
    await a.deleteAttachment(drop.id);
    expect(r2Has(inject("persist"), drop.id)).toBe(false);

    const orphan = await a.uploadAttachment(newId(), utf8("never saved"), "o");
    const fresh = await a.uploadAttachment(newId(), utf8("being saved right now"), "f");
    sql(`UPDATE attachment SET created_at = ${Date.now() - 25 * 3600 * 1000} WHERE id = '${orphan.id}'`);

    // A shared vault whose row disappears (the cascade a vault deletion would cause).
    const shared = await a.createSharedVault();
    const sItem = newId();
    const inShared = await a.uploadAttachment(sItem, utf8("shared"), "s", undefined, shared);
    await a.putItem(sItem, 0, { title: "s", attachments: [inShared] }, shared);
    sql(`PRAGMA foreign_keys = ON; DELETE FROM vault WHERE id = '${shared}'`);

    expect((await cron(baseUrl)).ok).toBe(true);
    await new Promise((r) => setTimeout(r, 1500));
    const left = sql<{ id: string }>(`SELECT id FROM attachment WHERE id IN ('${keep.id}', '${orphan.id}', '${fresh.id}', '${inShared.id}')`).map((r) => r.id);
    expect(left.sort()).toEqual([keep.id, fresh.id].sort());
    expect(r2Has(inject("persist"), orphan.id)).toBe(false);
    expect(r2Has(inject("persist"), inShared.id)).toBe(false);
    expect(r2Has(inject("persist"), keep.id)).toBe(true);
  });
});
