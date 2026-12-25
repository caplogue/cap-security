// 監査 T-10: the vault manifest on the real Worker — stored after writes, sent with /api/sync,
// accepted only for the vault's current seq, and a tampered or removed one is caught by the client.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, RollbackDetected, memoryManifestSeqs, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "manifest test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

type M = { seq: number; key_gen: number; hash: string; mac: string } | null;
const rawSync = async (c: CapClient) =>
  (await (await fetch(`${baseUrl}/api/sync?since=0&vault=${c.accountId}&trash=1`, { headers: { authorization: `Bearer ${c.token}` } })).json()) as {
    manifest: M;
    cursor: number;
  };
const putManifest = (c: CapClient, body: unknown) =>
  fetch(`${baseUrl}/api/manifest?vault=${c.accountId}`, {
    method: "PUT",
    headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });

async function reason(p: Promise<unknown>): Promise<string | null> {
  try {
    await p;
    return null;
  } catch (e) {
    if (e instanceof RollbackDetected) return e.reason;
    throw e;
  }
}

describe("vault manifest (監査 T-10)", () => {
  it("is stored after each write and checked on sync", async () => {
    const email = `manifest-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const seqs = memoryManifestSeqs();
    const a = new CapClient(baseUrl);
    a.manifestSeqs = seqs;
    await a.register(email, pw);
    await a.login(email, pw);
    expect((await rawSync(a)).manifest).toBeNull();
    await a.sync();
    const id = newId();
    await a.putItem(id, 0, { title: "one" });
    await a.putItem(id, 1, { title: "two" });
    await a.putItem(newId(), 0, { title: "three" });
    await a.deleteItem(id, 2);
    const r = await rawSync(a);
    expect(r.manifest).toMatchObject({ seq: r.cursor, key_gen: 0 });
    expect(r.cursor).toBe(5);
    await a.sync();
    expect(seqs.get(a.accountId!)).toBe(5);

    // the server keeps it only for the current seq, never lower, and checks the fields
    const m = r.manifest!;
    expect((await putManifest(a, { ...m, seq: 4 })).status).toBe(409);
    expect((await putManifest(a, { ...m, key_gen: 1 })).status).toBe(409);
    expect((await putManifest(a, { ...m, mac: "x" })).status).toBe(400);
    expect((await putManifest(a, m)).status).toBe(200);

    // a second device signed in fresh verifies it
    const b = new CapClient(baseUrl);
    await b.login(email, pw);
    expect((await b.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);

    // tampered MAC (as a hostile operator could): caught
    sql(`UPDATE vault_manifest SET mac = '${m.mac.startsWith("A") ? "B" : "A"}${m.mac.slice(1)}' WHERE vault_id = '${a.accountId}'`);
    expect(await reason(a.sync())).toBe("mac");
    sql(`UPDATE vault_manifest SET mac = '${m.mac}' WHERE vault_id = '${a.accountId}'`);
    expect(await reason(a.sync())).toBe(null);

    // an item rolled back to an older revision under the same seq: caught
    const row = sql<{ id: string; revision: number }>(`SELECT id, revision FROM item WHERE vault_id = '${a.accountId}' AND deleted_at IS NULL`)[0]!;
    sql(`UPDATE item SET revision = revision + 7 WHERE vault_id = '${a.accountId}' AND id = '${row.id}'`);
    expect(await reason(b.sync())).toBe("items");
    sql(`UPDATE item SET revision = ${row.revision} WHERE vault_id = '${a.accountId}' AND id = '${row.id}'`);

    // the manifest removed after this device saw one: caught
    sql(`DELETE FROM vault_manifest WHERE vault_id = '${a.accountId}'`);
    expect(await reason(a.sync())).toBe("missing");
  });

  // #2030: the web app's load() and a page's own read overlap right after login. A reply that left the server before
  // this device's own write (or another read) moved what it knows forward is older, not rolled back.
  it("does not take an overlapping older reply for a rollback", async () => {
    const email = `manifest-overlap-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const a = new CapClient(baseUrl);
    a.manifestSeqs = memoryManifestSeqs();
    await a.register(email, pw);
    await a.login(email, pw);
    await a.putItem(newId(), 0, { title: "one" });
    await a.sync();
    // hold the next /api/sync reply until the write below has gone through
    let held!: () => void;
    let arrived!: () => void;
    const gate = new Promise<void>((r) => (held = r));
    const got = new Promise<void>((r) => (arrived = r));
    let hold = true;
    const plain = a.fetch;
    a.fetch = async (input, init) => {
      const res = await plain(input, init);
      if (hold && String(input).includes("/api/sync")) {
        hold = false;
        arrived();
        await gate;
      }
      return res;
    };
    const slow = a.sync();
    await got;
    await a.putItem(newId(), 0, { title: "two" });
    held();
    expect(await reason(slow)).toBe(null);
    expect(a.rollback).toBeNull();
    // what the device knows did not move back: the next write and read go through
    await a.putItem(newId(), 0, { title: "three" });
    expect(await reason(a.sync())).toBe(null);
    expect((await a.sync()).items.filter((i) => !i.deleted)).toHaveLength(3);
  });

  it("does not take a vault list reload during a read of a shared vault for a rollback", async () => {
    const email = `manifest-reload-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const a = new CapClient(baseUrl);
    a.manifestSeqs = memoryManifestSeqs();
    await a.register(email, pw);
    await a.login(email, pw);
    const vid = await a.createSharedVault();
    await a.putItem(newId(), 0, { title: "shared one" }, vid);
    // a fresh login, as the web vault does right after signing in: the read of the shared vault is held
    // while the vault list is read again (the page reloads the list when the vault screen opens)
    const b = new CapClient(baseUrl);
    b.manifestSeqs = memoryManifestSeqs();
    // #3353: the read held here is the one on the network, so this sign-in does not carry the first pages
    const direct = b.fetch;
    b.fetch = async (input, init) => {
      if (String(input).endsWith("/api/login") && typeof init?.body === "string") {
        const { include: _skip, ...rest } = JSON.parse(init.body) as Record<string, unknown>;
        return direct(input, { ...init, body: JSON.stringify(rest) });
      }
      return direct(input, init);
    };
    await b.login(email, pw);
    b.fetch = direct;
    let held!: () => void;
    let arrived!: () => void;
    const gate = new Promise<void>((r) => (held = r));
    const got = new Promise<void>((r) => (arrived = r));
    let hold = true;
    const plain = b.fetch;
    b.fetch = async (input, init) => {
      const res = await plain(input, init);
      if (hold && String(input).includes(`/api/sync?since=0&vault=${encodeURIComponent(vid)}`)) {
        hold = false;
        arrived();
        await gate;
      }
      return res;
    };
    const slow = b.sync();
    await got;
    await b.reloadVaults();
    held();
    expect(await reason(slow)).toBe(null);
    expect(b.rollback).toBeNull();
    expect((await b.sync()).items.filter((i) => !i.deleted && i.vault_id === vid)).toHaveLength(1);
  });

  it("cannot be stored for a vault the caller is not in", async () => {
    const email = `manifest-ro-${Date.now()}@example.test`;
    const a = new CapClient(baseUrl);
    await a.register(email, pw);
    await a.login(email, pw);
    const res = await fetch(`${baseUrl}/api/manifest?vault=${newId()}`, {
      method: "PUT",
      headers: { authorization: `Bearer ${a.token}`, "content-type": "application/json" },
      body: JSON.stringify({ seq: 0, key_gen: 0, hash: "0".repeat(64), mac: "A".repeat(43) }),
    });
    expect(res.status).toBe(404);
  });
});
