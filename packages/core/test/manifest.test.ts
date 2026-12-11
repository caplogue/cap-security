// 監査 T-10: the vault manifest catches a server that serves an older or incomplete copy.
// A small in-memory stand-in for apps/server's item routes (sync, writes, trash, manifest).
import { describe, expect, it } from "vitest";
import {
  CapClient,
  DEFAULT_KDF,
  RollbackDetected,
  itemsHash,
  memoryManifestSeqs,
  newId,
  newVaultKey,
  signManifest,
  verifyManifest,
  type ManifestSeqStore,
  type VaultManifest,
} from "../src/index.ts";

type Row = { id: string; revision: number; seq: number; wrapped_ik: string | null; body: string | null; deleted: boolean; trashed: boolean };
type State = { rows: Map<string, Row>; manifest: VaultManifest | null };

const clone = (s: State): State => ({ rows: new Map([...s.rows].map(([k, r]) => [k, { ...r }])), manifest: s.manifest ? { ...s.manifest } : null });

class FakeServer {
  state: State = { rows: new Map(), manifest: null };
  /** an older server: no manifest in /api/sync, 404 on PUT /api/manifest */
  noManifest = false;
  /** ids /api/sync leaves out (withholding) */
  hide = new Set<string>();
  manifestPuts = 0;

  private maxSeq() {
    let m = 0;
    for (const r of this.state.rows.values()) m = Math.max(m, r.seq);
    return m;
  }

  fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const u = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    const ifMatch = Number((init?.headers as Record<string, string> | undefined)?.["if-match"] ?? "-1");
    const ok = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
    const s = this.state;
    if (method === "GET" && u.pathname === "/api/sync") {
      const since = Number(u.searchParams.get("since"));
      const rows = [...s.rows.values()].filter((r) => r.seq > since && !this.hide.has(r.id)).sort((a, b) => a.seq - b.seq);
      return ok({
        cursor: rows.length ? rows[rows.length - 1]!.seq : since,
        has_more: false,
        ...(this.noManifest ? {} : { manifest: s.manifest }),
        items: rows.map((r) => ({
          id: r.id,
          revision: r.revision,
          wrapped_ik: r.wrapped_ik,
          body: r.body,
          updated_at: 1,
          deleted: r.deleted,
          ...(r.trashed ? { trashed: true, trashed_at: 1 } : {}),
        })),
      });
    }
    if (method === "PUT" && u.pathname === "/api/manifest") {
      if (this.noManifest) return ok({ error: "not found" }, 404);
      if (body.seq !== this.maxSeq() || (s.manifest && body.seq < s.manifest.seq)) return ok({ error: "vault moved on" }, 409);
      this.manifestPuts++;
      s.manifest = { seq: body.seq, key_gen: body.key_gen, hash: body.hash, mac: body.mac };
      return ok({ seq: body.seq });
    }
    const m = /^\/api\/items\/([^/]+)(?:\/(trash|restore))?$/.exec(u.pathname);
    if (m) {
      const id = decodeURIComponent(m[1]!);
      const cur = s.rows.get(id);
      const seq = this.maxSeq() + 1;
      if (method === "PUT") {
        if ((cur?.revision ?? 0) !== ifMatch) return ok({ error: "revision mismatch" }, 409);
        s.rows.set(id, { id, revision: ifMatch + 1, seq, wrapped_ik: body.wrapped_ik, body: body.body, deleted: false, trashed: false });
        return ok({ id, revision: ifMatch + 1, seq });
      }
      if (!cur || cur.revision !== ifMatch || cur.deleted) return ok({ error: "revision mismatch" }, 409);
      if (method === "POST") {
        s.rows.set(id, { ...cur, revision: ifMatch + 1, seq, wrapped_ik: body.wrapped_ik, body: body.body, trashed: m[2] === "trash" });
        return ok({ id, revision: ifMatch + 1, seq });
      }
      if (method === "DELETE") {
        if (!cur.trashed) return ok({ error: "trash first", revision: cur.revision }, 409);
        s.rows.set(id, { ...cur, revision: ifMatch + 1, seq, wrapped_ik: null, body: null, deleted: true, trashed: false });
        return ok({ id, revision: ifMatch + 1, deleted: true, seq });
      }
    }
    return ok({ error: "not found" }, 404);
  };
}

const ACCOUNT = "acct_" + "a".repeat(20);

/** A client with its keys set directly (no register / login: the fake server has no accounts). */
function clientFor(server: FakeServer, vk: Uint8Array, seqs: ManifestSeqStore = memoryManifestSeqs()): CapClient {
  const c = new CapClient("http://localhost:1", "token");
  c.fetch = server.fetch;
  c.manifestSeqs = seqs;
  (c as unknown as { keys: unknown }).keys = {
    accountId: ACCOUNT,
    ak: null,
    vk,
    kdf: DEFAULT_KDF,
    sk: null,
    vaults: new Map([[ACCOUNT, { id: ACCOUNT, kind: "personal", role: "owner", key: vk }]]),
  };
  return c;
}

async function rollbackOf(p: Promise<unknown>): Promise<string | null> {
  try {
    await p;
    return null;
  } catch (e) {
    if (e instanceof RollbackDetected) return e.reason;
    throw e;
  }
}

describe("vault manifest (監査 T-10)", () => {
  it("signs and verifies; any changed field fails", async () => {
    const vk = newVaultKey();
    const hash = await itemsHash([
      ["b", 2],
      ["a", 1],
    ]);
    expect(hash).toBe(await itemsHash([["a", 1], ["b", 2]]));
    const m = await signManifest(vk, ACCOUNT, 0, 7, hash);
    expect(await verifyManifest(vk, ACCOUNT, m)).toBe(true);
    expect(await verifyManifest(vk, ACCOUNT, { ...m, seq: 6 })).toBe(false);
    expect(await verifyManifest(vk, ACCOUNT, { ...m, key_gen: 1 })).toBe(false);
    expect(await verifyManifest(vk, ACCOUNT, { ...m, hash: await itemsHash([["a", 1]]) })).toBe(false);
    expect(await verifyManifest(vk, "other_vault_id_xxxxxxx", m)).toBe(false);
    expect(await verifyManifest(newVaultKey(), ACCOUNT, m)).toBe(false);
  });

  it("ordinary writes, trash, delete and sync raise nothing", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const seqs = memoryManifestSeqs();
    const a = clientFor(server, vk, seqs);
    const s0 = await a.sync();
    expect(s0.items).toEqual([]);
    const [x, y, z] = [newId(), newId(), newId()];
    await a.putItem(x, 0, { title: "x" });
    await a.putItem(y, 0, { title: "y" });
    await a.putItem(z, 0, { title: "z" });
    expect(server.state.manifest?.seq).toBe(3);
    const s1 = await a.sync(s0.cursors);
    expect(s1.items).toHaveLength(3);
    await a.putItem(x, 1, { title: "x2" });
    await a.deleteItem(y, 1); // trash, then delete
    await a.trashItem(z, 1, { title: "z" });
    await a.restoreItem(z, 2, { title: "z" });
    expect(server.state.manifest?.seq).toBe(8);
    // incremental and full syncs both check the list against the manifest
    await a.sync(s1.cursors);
    await a.sync();
    expect(seqs.get(ACCOUNT)).toBe(8);

    // a second device that never wrote verifies the same manifest
    const b = clientFor(server, vk);
    const all = await b.sync();
    expect(all.items.filter((i) => !i.deleted).map((i) => i.body?.title).sort()).toEqual(["x2", "z"]);
    // it writes too; the first device catches up (its shortcut no longer fits) and signs again
    await b.putItem(x, 2, { title: "x3" });
    await a.putItem(z, 3, { title: "z2" });
    expect(server.state.manifest?.seq).toBe(10);
    await a.sync();
    await b.sync();
  });

  it("a server that returns an older copy (lower seq) is caught", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const seqs = memoryManifestSeqs();
    const a = clientFor(server, vk, seqs);
    await a.sync();
    const id = newId();
    await a.putItem(id, 0, { title: "v1", password: "old" });
    const old = clone(server.state); // a consistent, correctly signed copy at seq 1
    await a.putItem(id, 1, { title: "v1", password: "new" });
    await a.putItem(newId(), 0, { title: "second" });
    await a.sync();
    expect(seqs.get(ACCOUNT)).toBe(3);

    server.state = old;
    expect(await rollbackOf(a.sync())).toBe("seq");
    // a fresh session on this device (seq kept in the store) catches it too, from scratch
    expect(await rollbackOf(clientFor(server, vk, seqs).sync())).toBe("seq");
    // and a write does not sign over the older copy
    expect(await rollbackOf(clientFor(server, vk, seqs).putItem(newId(), 0, { title: "on top" }))).toBe("seq");
  });

  it("after a rollback the session refuses every item write until it is locked", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const seqs = memoryManifestSeqs();
    const a = clientFor(server, vk, seqs);
    await a.sync();
    const id = newId();
    await a.putItem(id, 0, { title: "v1" });
    const old = clone(server.state);
    await a.putItem(id, 1, { title: "v2" });
    await a.sync();
    server.state = old;
    expect(a.rollback).toBeNull();
    expect(await rollbackOf(a.sync())).toBe("seq");
    const halted = a.rollback;
    expect(halted).toBeInstanceOf(RollbackDetected);
    const puts = server.manifestPuts;
    await expect(a.putItem(newId(), 0, { title: "on top" })).rejects.toBe(halted);
    await expect(a.trashItem(id, 1, { title: "v1" })).rejects.toBe(halted);
    await expect(a.deleteItem(id, 1)).rejects.toBe(halted);
    expect(server.manifestPuts).toBe(puts);
    expect(server.state.rows.size).toBe(1);
    a.lock();
    expect(a.rollback).toBeNull();
  });

  it("a changed MAC is caught", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const a = clientFor(server, vk);
    await a.sync();
    await a.putItem(newId(), 0, { title: "one" });
    const m = server.state.manifest!;
    const mac = m.mac.startsWith("A") ? "B" + m.mac.slice(1) : "A" + m.mac.slice(1);
    server.state.manifest = { ...m, mac };
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe("mac");
    // a manifest re-signed under another key (the server's own) is no better
    server.state.manifest = await signManifest(newVaultKey(), ACCOUNT, 0, m.seq, m.hash);
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe("mac");
    // nor one with a higher seq it made up
    server.state.manifest = { ...m, seq: m.seq + 5 };
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe("mac");
  });

  it("rows that differ from the signed list are caught (withheld item, one item rolled back)", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const a = clientFor(server, vk);
    await a.sync();
    const [x, y] = [newId(), newId()];
    await a.putItem(x, 0, { title: "x" });
    const xOld = { ...server.state.rows.get(x)! };
    await a.putItem(y, 0, { title: "y" });
    await a.putItem(x, 1, { title: "x2" });

    server.hide.add(y);
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe("items");
    server.hide.clear();

    // x served at its old revision (a valid old ciphertext) under the current seq
    const cur = server.state.rows.get(x)!;
    server.state.rows.set(x, { ...xOld, seq: cur.seq });
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe("items");
  });

  it("a manifest that disappears after this device saw one is caught", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const seqs = memoryManifestSeqs();
    const a = clientFor(server, vk, seqs);
    await a.sync();
    await a.putItem(newId(), 0, { title: "one" });
    await a.sync();
    server.state.manifest = null;
    expect(await rollbackOf(a.sync())).toBe("missing");
    // a device that never saw one has nothing to compare with
    expect(await rollbackOf(clientFor(server, vk).sync())).toBe(null);
  });

  it("an older server without manifests works as before", async () => {
    const server = new FakeServer();
    server.noManifest = true;
    const vk = newVaultKey();
    const a = clientFor(server, vk);
    await a.sync();
    const id = newId();
    await a.putItem(id, 0, { title: "one" });
    await a.putItem(id, 1, { title: "two" });
    const s = await a.sync();
    expect(s.items.map((i) => i.body?.title)).toEqual(["two"]);
    expect(server.manifestPuts).toBe(0);
  });

  it("a manifest behind the latest rows (a write by an older client) is not an error", async () => {
    const server = new FakeServer();
    const vk = newVaultKey();
    const a = clientFor(server, vk);
    await a.sync();
    await a.putItem(newId(), 0, { title: "signed" });
    // a row written without a new manifest
    const other = clientFor(server, vk);
    other.fetch = (input, init) => (String(input).includes("/api/manifest") ? Promise.resolve(new Response("{}", { status: 404 })) : server.fetch(input, init));
    await other.sync();
    await other.putItem(newId(), 0, { title: "unsigned" });
    expect(server.state.manifest?.seq).toBe(1);
    expect((await a.sync()).items).toHaveLength(2);
    // the next write signs everything again
    await a.putItem(newId(), 0, { title: "third" });
    expect(server.state.manifest?.seq).toBe(3);
    await clientFor(server, vk).sync();
  });
});
