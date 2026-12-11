// Offline copy (v0.17): the device keeps the vault as the server holds it
// (ciphertext, wrapped keys, KDF parameters) and opens it with the master
// password and no network. Since v0.23 changes made there wait in the copy
// (ciphertext only) and are sent at the next online unlock.
import { afterEach, describe, expect, inject, it, vi } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient, type ItemBody, type OfflineSnapshot, RollbackDetected, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "offline test master password, long enough";

async function account(tag: string) {
  const email = `offline-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

afterEach(() => vi.unstubAllGlobals());

/** Any network call from here on fails the test. */
function noNetwork() {
  const f = vi.fn(() => Promise.reject(new Error("network used")));
  vi.stubGlobal("fetch", f);
  return f;
}

describe("offline copy", () => {
  it("opens with the master password and no network, read only, and holds no plaintext", async () => {
    const { c, email } = await account("a");
    const id1 = newId();
    const id2 = newId();
    await c.putItem(id1, 0, { title: "Bank secret title", username: "alice", password: "pa55-offline-word" } satisfies ItemBody);
    await c.putItem(id2, 0, { title: "Mail", password: "second" } satisfies ItemBody);
    const shared = await c.createSharedVault();
    await c.putItem(newId(), 0, { title: "Team wifi", password: "shared-pass" } satisfies ItemBody, shared);
    // a deleted item must not come back offline
    await c.deleteItem(id2, 1);
    await c.sync({});

    const snap = await c.offlineSnapshot(email);
    const stored = JSON.stringify(snap);
    for (const plain of ["Bank secret title", "pa55-offline-word", "alice", "shared-pass", pw]) expect(stored).not.toContain(plain);
    expect(snap.email).toBe(email);
    expect(snap.account_id).toBe(c.accountId);

    const fetchSpy = noNetwork();
    const off = new CapClient(baseUrl);
    await expect(off.unlockOffline(JSON.parse(stored) as OfflineSnapshot, "wrong password, long enough")).rejects.toThrow(/master password/);
    await off.unlockOffline(JSON.parse(stored) as OfflineSnapshot, pw);
    expect(off.isOffline).toBe(true);
    const r = await off.sync({});
    const titles = r.items.filter((i) => !i.deleted).map((i) => (i.body as ItemBody).title).sort();
    expect(titles).toEqual(["Bank secret title", "Team wifi"]);
    expect(r.items.find((i) => i.id === id1)?.body?.password).toBe("pa55-offline-word");
    // writes stay on this device (v0.23); anything else that needs the server is refused
    await off.putItem(newId(), 0, { title: "x" });
    expect(off.pendingCount).toBe(1);
    await expect(off.createSharedVault()).rejects.toThrow(/offline/);
    expect(fetchSpy).not.toHaveBeenCalled();
    off.lock();
    expect(off.isOffline).toBe(false);
    expect(() => off.vaults()).toThrow(/locked/);
  });

  it("follows later syncs (incremental changes and deletes)", async () => {
    const { c, email } = await account("b");
    const a = newId();
    await c.putItem(a, 0, { title: "first" });
    const first = await c.sync({});
    await c.putItem(a, 1, { title: "first, edited" });
    const b = newId();
    await c.putItem(b, 0, { title: "second" });
    await c.sync(first.cursors);
    await c.deleteItem(b, 1);
    const last = await c.sync((await c.sync(first.cursors)).cursors);
    expect(last.items).toEqual([]);
    const snap = await c.offlineSnapshot(email);

    noNetwork();
    const off = new CapClient(baseUrl);
    await off.unlockOffline(snap, pw);
    const r = await off.sync({});
    expect(r.items.map((i) => (i.body as ItemBody).title)).toEqual(["first, edited"]);
  });

  it("can be taken on a second device (keys fetched again) and refuses weak KDF parameters or another format", async () => {
    const { c, email } = await account("c");
    await c.putItem(newId(), 0, { title: "one" });
    await c.sync({});
    // a second device that never typed the password: it fetches salt and wrapped VK itself
    const d = new CapClient(baseUrl, c.token);
    await d.unlock(email, pw);
    await d.sync({});
    const snap = await d.offlineSnapshot(email);
    noNetwork();
    const weak = { ...snap, kdf: { m: 1024, t: 1, p: 1 } };
    await expect(new CapClient(baseUrl).unlockOffline(weak, pw)).rejects.toThrow(/KDF/);
    await expect(new CapClient(baseUrl).unlockOffline({ ...snap, v: 2 } as unknown as OfflineSnapshot, pw)).rejects.toThrow(/offline copy/);
    const off = new CapClient(baseUrl);
    await off.unlockOffline(snap, pw);
    expect((await off.sync({})).items).toHaveLength(1);
  });

  it("is not available while locked", async () => {
    const { c, email } = await account("d");
    c.lock();
    await expect(c.offlineSnapshot(email)).rejects.toThrow(/locked/);
  });
});

describe("offline copy and the vault manifest (監査 T-10)", () => {
  it("keeps the verified manifests, opens with them, and refuses a copy whose manifest or rows were changed", async () => {
    const { c, email } = await account("t10");
    const a = newId();
    await c.putItem(a, 0, { title: "kept", password: "one" });
    await c.putItem(newId(), 0, { title: "in the trash" });
    const t = (await c.sync({})).items.find((i) => i.body?.title === "in the trash")!;
    await c.trashItem(t.id, t.revision, t.body);
    await c.putItem(a, 1, { title: "kept", password: "two" });
    await c.sync({});
    const snap = await c.offlineSnapshot(email);
    const own = snap.manifests?.[c.accountId!];
    expect(own?.manifest.seq).toBe(snap.cursors[c.accountId!]);
    expect(own?.live).toHaveLength(2); // the trash counts
    const text = JSON.stringify(snap);

    noNetwork();
    const open = async (f: (s: OfflineSnapshot) => void) => {
      const s = JSON.parse(text) as OfflineSnapshot;
      f(s);
      const off = new CapClient(baseUrl);
      try {
        await off.unlockOffline(s, pw);
        return off.isOffline ? "open" : "closed";
      } catch (e) {
        expect(off.isOffline).toBe(false);
        return e instanceof RollbackDetected ? e.reason : String(e);
      }
    };
    expect(await open(() => {})).toBe("open");
    // a copy from before manifests existed opens as before
    expect(await open((s) => delete s.manifests)).toBe("open");
    // a changed MAC, a manifest of a later state than the rows, an older row, a row taken out of the list
    expect(await open((s) => (s.manifests![c.accountId!]!.manifest.mac = "A".repeat(43)))).toBe("mac");
    expect(await open((s) => (s.cursors[c.accountId!] = s.cursors[c.accountId!]! - 1))).toBe("items");
    expect(await open((s) => (s.rows[c.accountId!]![0]!.revision = 1))).toBe("items");
    expect(await open((s) => s.manifests![c.accountId!]!.live.pop())).toBe("items");
  });

  it("after a rollback the session refuses writes and offline copies until it is locked", async () => {
    const { c, email } = await account("t10b");
    await c.putItem(newId(), 0, { title: "x" });
    await c.sync({});
    // the server (here: a stand-in in front of it) returns the vault without its manifest
    const real = c.fetch;
    c.fetch = async (input, init) => {
      const r = await real(input, init);
      if (!String(input).includes("/api/sync")) return r;
      const j = (await r.json()) as Record<string, unknown>;
      delete j.manifest;
      return new Response(JSON.stringify(j), { status: r.status, headers: { "content-type": "application/json" } });
    };
    await expect(c.sync({})).rejects.toBeInstanceOf(RollbackDetected);
    expect(c.rollback?.reason).toBe("missing");
    c.fetch = real;
    await expect(c.putItem(newId(), 0, { title: "on top" })).rejects.toBe(c.rollback);
    await expect(c.offlineSnapshot(email)).rejects.toBe(c.rollback);
    c.lock();
    expect(c.rollback).toBeNull();
  });
});

describe("writing offline (v0.23)", () => {
  /** Opens c's offline copy on a new client with the network cut. */
  async function offlineOf(c: CapClient, email: string) {
    await c.sync({});
    const snap = await c.offlineSnapshot(email);
    const real = globalThis.fetch;
    const fetchSpy = noNetwork();
    const off = new CapClient(baseUrl);
    await off.unlockOffline(snap, pw);
    return { off, fetchSpy, restore: () => vi.stubGlobal("fetch", real) };
  }
  const titles = async (c: CapClient) =>
    (await c.sync({})).items.filter((i) => !i.deleted).map((i) => (i.body as ItemBody).title).sort();

  it("keeps new items, edits and deletes in the copy (ciphertext only), shows them, and sends them online", async () => {
    const { c, email } = await account("w1");
    const keep = newId();
    const gone = newId();
    await c.putItem(keep, 0, { title: "Bank", password: "old-pass" });
    await c.putItem(gone, 0, { title: "To delete" });
    const { off, fetchSpy, restore } = await offlineOf(c, email);

    const fresh = newId();
    const rev = await off.putItem(fresh, 0, { title: "Made offline", password: "fresh-secret-1" });
    expect(rev).toBe(1);
    await off.putItem(fresh, rev, { title: "Made offline", password: "fresh-secret-2" });
    expect(await off.putItem(keep, 1, { title: "Bank", password: "new-offline-pass" })).toBe(2);
    await off.deleteItem(gone, 1);
    // an item made and deleted offline never reaches the server
    const tmp = newId();
    await off.putItem(tmp, 0, { title: "Scratch" });
    await off.deleteItem(tmp, 1);
    expect(off.pendingCount).toBe(3);
    expect(await titles(off)).toEqual(["Bank", "Made offline"]);
    expect(fetchSpy).not.toHaveBeenCalled();

    const copy = off.offlineCopy!;
    const stored = JSON.stringify(copy);
    for (const plain of ["new-offline-pass", "fresh-secret-2", "Made offline", pw]) expect(stored).not.toContain(plain);
    // locked and opened again: the changes are still there
    off.lock();
    const again = new CapClient(baseUrl);
    await again.unlockOffline(JSON.parse(stored) as OfflineSnapshot, pw);
    expect(again.pendingCount).toBe(3);
    const r = await again.sync({});
    expect(r.items.find((i) => i.id === keep)?.body?.password).toBe("new-offline-pass");
    expect(r.items.find((i) => i.id === fresh)?.body?.password).toBe("fresh-secret-2");
    restore();

    // online again: sent in order, nothing left
    const on = new CapClient(baseUrl);
    await on.login(email, pw);
    const res = await on.sendPending(JSON.parse(stored) as OfflineSnapshot);
    expect(res).toMatchObject({ sent: 3, copies: [], kept: [], dropped: 0, left: 0 });
    expect(on.pendingCount).toBe(0);
    const items = (await on.sync({})).items.filter((i) => !i.deleted);
    expect(items.map((i) => (i.body as ItemBody).title).sort()).toEqual(["Bank", "Made offline"]);
    expect(items.find((i) => i.id === keep)?.body?.password).toBe("new-offline-pass");
    expect(items.find((i) => i.id === fresh)?.revision).toBe(1);
    // a fresh copy carries nothing pending
    expect((await on.offlineSnapshot(email)).pending).toBeUndefined();
  });

  it("never overwrites a newer version on the server: an edit becomes a second item, a delete is not done", async () => {
    const { c, email } = await account("w2");
    const a = newId();
    const b = newId();
    await c.putItem(a, 0, { title: "Shared login", password: "v1" });
    await c.putItem(b, 0, { title: "Other", password: "b1" });
    const { off, restore } = await offlineOf(c, email);
    await off.putItem(a, 1, { title: "Shared login", password: "offline-edit" });
    await off.deleteItem(b, 1);
    const copy = off.offlineCopy!;
    restore();
    // meanwhile another device changed both
    await c.putItem(a, 1, { title: "Shared login", password: "online-edit" });
    await c.putItem(b, 1, { title: "Other", password: "b2" });

    const on = new CapClient(baseUrl);
    await on.login(email, pw);
    const res = await on.sendPending(copy);
    expect(res.sent).toBe(2);
    expect(res.copies).toHaveLength(1);
    expect(res.copies[0]!.title).toBe("Shared login");
    expect(res.kept).toEqual([{ vault_id: on.accountId, id: b }]);
    const items = (await on.sync({})).items.filter((i) => !i.deleted);
    const pws = items.filter((i) => (i.body as ItemBody).title === "Shared login").map((i) => (i.body as ItemBody).password).sort();
    expect(pws).toEqual(["offline-edit", "online-edit"]);
    expect(items.find((i) => i.id === b)?.body?.password).toBe("b2");
  });

  it("keeps what could not be sent when the connection drops part way", async () => {
    const { c, email } = await account("w3");
    const { off, restore } = await offlineOf(c, email);
    for (const t of ["one", "two", "three"]) await off.putItem(newId(), 0, { title: t });
    const copy = off.offlineCopy!;
    restore();
    const on = new CapClient(baseUrl);
    await on.login(email, pw);
    const real = globalThis.fetch;
    let puts = 0;
    vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
      // item writes only: the vault manifest PUT after each one (監査 T-10) is best effort
      if (init?.method === "PUT" && String(url).includes("/api/items/") && ++puts === 2) return Promise.reject(new TypeError("network down"));
      return real(url, init);
    });
    await expect(on.sendPending(copy)).rejects.toMatchObject({ pendingResult: { sent: 1, left: 2 } });
    vi.stubGlobal("fetch", real);
    expect(on.pendingCount).toBe(2);
    await on.sync({});
    const next = await on.offlineSnapshot(email);
    expect(next.pending).toHaveLength(2);
    // sent from the new copy: everything arrives once
    expect((await on.sendPending(next)).sent).toBe(2);
    expect(await titles(on)).toEqual(["one", "three", "two"]);
  });

  it("refuses writes to a vault that is read only for this account, and copies of another account", async () => {
    const { c, email } = await account("w4");
    const shared = await c.createSharedVault();
    await c.sync({});
    const snap = await c.offlineSnapshot(email);
    expect(snap.vaults.find((v) => v.id === shared)?.role).toBe("owner");
    // a copy taken before v0.23 has no role: read only
    const old = { ...snap, vaults: snap.vaults.map(({ role: _r, ...v }) => v) };
    const real = globalThis.fetch;
    noNetwork();
    const off = new CapClient(baseUrl);
    await off.unlockOffline(old, pw);
    await expect(off.putItem(newId(), 0, { title: "x" }, shared)).rejects.toThrow(/read only/);
    await off.putItem(newId(), 0, { title: "mine" });
    vi.stubGlobal("fetch", real);
    const other = await account("w4b");
    await expect(other.c.sendPending(off.offlineCopy!)).rejects.toThrow(/another account/);
    expect(ApiError).toBeDefined();
  });
});
