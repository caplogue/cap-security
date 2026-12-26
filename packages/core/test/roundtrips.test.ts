// #3353 (点検書 P5・P7・設計 D5): a sign-in and an unlock ask the server to carry the vault list, the first page of
// each vault and the account's status in its answer (`include`, server src/first.ts). The requests are counted
// here against a fake server with 3 vaults (the personal one and 2 shared), with and without `first`.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  CapClient,
  DEFAULT_KDF,
  RollbackDetected,
  deriveAuthKey,
  deriveKek,
  deriveMasterKey,
  encryptItem,
  generateAccountKeyPair,
  itemsHash,
  memoryManifestSeqs,
  newId,
  newSalt,
  newVaultKey,
  sealVaultKey,
  signManifest,
  toB64url,
  wrapPrivateKey,
  wrapVaultKey,
} from "../src/index.ts";

/** #3358: the limits live in docs/speed-budget.json only (CAP_SPEED_BUDGET: another file, to see the test fail) */
const BUDGET = (JSON.parse(readFileSync(process.env.CAP_SPEED_BUDGET ?? new URL("../../../docs/speed-budget.json", import.meta.url), "utf8")) as { roundtrips: { signin: number; unlock: number } }).roundtrips;

const EMAIL = "roundtrips@example.com";
const PASSWORD = "correct horse battery staple 3353";
const BASE = "https://vault.example.test";

type Row = { id: string; revision: number; seq: number; wrapped_ik: string; body: string; updated_at: number; deleted: boolean };

/**
 * An account with a personal vault and 2 shared vaults it owns, 4 items each, every vault with a signed manifest.
 * first: the server answers `include` (a server from #3352 on); rotateDue: the first shared vault is due a rotation.
 */
async function fakeServer(opts: { first: boolean; rotateDue?: boolean }) {
  const accountId = newId();
  const salt = newSalt();
  const mk = await deriveMasterKey(PASSWORD, salt, DEFAULT_KDF);
  const ak = toB64url(await deriveAuthKey(mk));
  const vk = newVaultKey();
  const wrappedVk = await wrapVaultKey(await deriveKek(mk), vk, accountId);
  const kp = await generateAccountKeyPair();
  const wrappedSk = await wrapPrivateKey(vk, kp.privateKey, accountId);
  const vaultKeys = new Map<string, Uint8Array>([[accountId, vk]]);
  const shared = [newId(), newId()];
  for (const id of shared) vaultKeys.set(id, newVaultKey());
  const rows = new Map<string, Row[]>();
  const manifests = new Map<string, unknown>();
  for (const [vid, key] of vaultKeys) {
    const list: Row[] = [];
    for (let i = 0; i < 4; i++) {
      const id = newId();
      list.push({ id, revision: 1, seq: i + 1, ...(await encryptItem(key, id, 1, { title: `${vid === accountId ? "own" : "shared"} ${i}`, password: "p" })), updated_at: 1, deleted: false });
    }
    rows.set(vid, list);
    manifests.set(vid, await signManifest(key, vid, 0, list.length, await itemsHash(list.map((r) => [r.id, r.revision] as const))));
  }
  const vaultsBody = {
    public_key: toB64url(kp.publicKey),
    wrapped_private_key: wrappedSk,
    vaults: [
      { id: accountId, kind: "personal", role: "owner", wrapped_vault_key: null },
      ...(await Promise.all(
        shared.map(async (id, i) => ({
          id,
          kind: "shared",
          role: "owner",
          key_gen: 0,
          wrapped_vault_key: await sealVaultKey(kp.publicKey, vaultKeys.get(id)!, id, accountId),
          ...(opts.rotateDue && i === 0 ? { rotate_due: 1 } : {}),
        })),
      )),
    ],
  };
  const syncPage = (vid: string, since: number) => {
    const list = (rows.get(vid) ?? []).filter((r) => r.seq > since);
    return { vault_id: vid, cursor: list.length ? list[list.length - 1]!.seq : since, has_more: false, manifest: manifests.get(vid) ?? null, items: list.map(({ seq: _s, ...r }) => r) };
  };
  const accountBody = { account_id: accountId, email: EMAIL, wrapped_vk: wrappedVk, email_verified: true, key_only: false };
  const first = () => ({ vaults: vaultsBody, status: accountBody, sync: Object.fromEntries([...vaultKeys.keys()].map((v) => [v, syncPage(v, 0)])) });
  const seen: string[] = [];
  /** what was asked, as "METHOD path" (and the `include` field of a sign-in, when one was sent) */
  const includes: unknown[] = [];
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    seen.push(`${init?.method ?? "GET"} ${url.pathname}`);
    const withFirst = <T extends object>(b: T) => {
      includes.push(body.include);
      return opts.first && Array.isArray(body.include) ? { ...b, first: first() } : b;
    };
    switch (url.pathname) {
      case "/api/prelogin":
        return json({ salt: toB64url(salt), kdf: DEFAULT_KDF });
      case "/api/login":
        if (body.ak !== ak) return json({ error: "invalid credentials" }, 401);
        return json(withFirst({ token: "t1", account_id: accountId, wrapped_vk: wrappedVk }));
      case "/api/session/renew":
        if (body.ak !== ak) return json({ error: "invalid credentials" }, 403);
        return json(withFirst({ token: "t2" }));
      case "/api/account":
        return json(accountBody);
      case "/api/vaults":
        return json(vaultsBody);
      case "/api/sync":
        return json(syncPage(url.searchParams.get("vault") ?? accountId, Number(url.searchParams.get("since") ?? "0")));
      default:
        return json({ error: "not found" }, 404);
    }
  };
  return { fetch, seen, includes, accountId, shared };
}

/** What the web vault does to show the list: the sign-in (or unlock), then the status and the sync side by side. */
async function openList(c: CapClient, how: "signin" | "unlock") {
  if (how === "signin") await c.login(EMAIL, PASSWORD);
  else await c.unlock(EMAIL, PASSWORD);
  const [status, list] = await Promise.all([c.accountStatus(), c.sync()]);
  return { status, list };
}

const titles = (r: Awaited<ReturnType<typeof openList>>) => r.list.items.map((i) => (i.body as { title: string } | null)?.title).sort();

describe("sign-in and unlock round trips (#3353)", () => {
  it("a sign-in to 3 vaults takes 2 round trips (prelogin, login) up to the list", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const r = await openList(c, "signin");
    expect(s.seen.length).toBeLessThanOrEqual(BUDGET.signin);
    expect(s.seen).toEqual(["POST /api/prelogin", "POST /api/login"]);
    expect(c.vaults()).toHaveLength(3);
    expect(r.list.items).toHaveLength(12);
    expect(r.list.unreadable).toEqual([]);
    expect(r.status).toEqual({ verified: true, verifyBy: null, keyOnly: false });
    expect(s.includes).toEqual([["vaults", "sync", "status"]]);
    // the carried pages are used once: the next sync asks the server from the cursors
    await c.sync(r.list.cursors);
    expect(s.seen.slice(2)).toEqual(["GET /api/sync", "GET /api/sync", "GET /api/sync"]);
  });

  it("an unlock after a lock takes 2 round trips (prelogin, renew) up to the list", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    await openList(c, "signin");
    c.lock();
    s.seen.length = 0;
    const r = await openList(c, "unlock");
    expect(s.seen.length).toBeLessThanOrEqual(BUDGET.unlock);
    expect(s.seen).toEqual(["POST /api/prelogin", "POST /api/session/renew"]);
    expect(r.list.items).toHaveLength(12);
    expect(c.token).toBe("t2");
  });

  it("a wrong password at the unlock reads as before (decryption failed), and nothing is kept", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    await openList(c, "signin");
    c.lock();
    await expect(c.unlock(EMAIL, "not the password")).rejects.toThrow("decryption failed");
    expect(() => c.vaults()).toThrow("vault is locked");
  });

  it("against a server without `first` the same list comes the way it did before", async () => {
    const withFirst = await fakeServer({ first: true });
    const old = await fakeServer({ first: false });
    const a = new CapClient(BASE);
    a.fetch = old.fetch;
    const r = await openList(a, "signin");
    expect(old.seen).toEqual(["POST /api/prelogin", "POST /api/login", "GET /api/vaults", "GET /api/account", "GET /api/sync", "GET /api/sync", "GET /api/sync"]);
    expect(r.list.items).toHaveLength(12);
    expect(titles(r)).toEqual(["own 0", "own 1", "own 2", "own 3", "shared 0", "shared 0", "shared 1", "shared 1", "shared 2", "shared 2", "shared 3", "shared 3"]);
    a.lock();
    old.seen.length = 0;
    const u = await openList(a, "unlock");
    expect(old.seen).toEqual(["POST /api/prelogin", "POST /api/session/renew", "GET /api/account", "GET /api/vaults", "GET /api/account", "GET /api/sync", "GET /api/sync", "GET /api/sync"]);
    expect(titles(u)).toEqual(titles(r));

    // the same titles with `first`
    const b = new CapClient(BASE);
    b.fetch = withFirst.fetch;
    expect(titles(await openList(b, "signin"))).toEqual(titles(r));
  });

  it("an unlock with renewOnUnlock off (command line, local MCP) is as before: the password is checked here first", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE, "t0");
    c.renewOnUnlock = false;
    c.fetch = s.fetch;
    await expect(c.unlock(EMAIL, "not the password")).rejects.toThrow("decryption failed");
    expect(s.seen).toEqual(["POST /api/prelogin", "GET /api/account"]);
    s.seen.length = 0;
    await openList(c, "unlock");
    expect(s.seen).toEqual(["POST /api/prelogin", "GET /api/account", "GET /api/vaults", "GET /api/account", "GET /api/sync", "GET /api/sync", "GET /api/sync"]);
  });

  it("a carried page that is older than what this device verified is caught as a rollback", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    // this device had seen the personal vault at seq 9: the server's (carried) copy at seq 4 is older
    c.manifestSeqs = memoryManifestSeqs({ [s.accountId]: 9 });
    await c.login(EMAIL, PASSWORD);
    let caught: unknown = null;
    try {
      await c.sync();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(RollbackDetected);
    expect((caught as RollbackDetected).reason).toBe("seq");
    // the same as against a server without first
    const old = await fakeServer({ first: false });
    const d = new CapClient(BASE);
    d.fetch = old.fetch;
    d.manifestSeqs = memoryManifestSeqs({ [old.accountId]: 9 });
    await d.login(EMAIL, PASSWORD);
    await expect(d.sync()).rejects.toBeInstanceOf(RollbackDetected);
  });

  it("a vault due a rotation: the list comes first, rotateDue() asks the server only after it", async () => {
    const s = await fakeServer({ first: true, rotateDue: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const stages: string[] = [];
    c.onStage = (name) => stages.push(name);
    const r = await openList(c, "signin");
    // no request of the rotation before the list
    expect(s.seen.length).toBeLessThanOrEqual(BUDGET.signin);
    expect(s.seen).toEqual(["POST /api/prelogin", "POST /api/login"]);
    expect(r.list.items).toHaveLength(12);
    expect(stages).not.toContain("rotate");
    expect(c.rotationsDue()).toEqual([s.shared[0]]);
    await c.rotateDue();
    // the rotation ran after the list (here the fake server cannot list members: it stays due, the unlock is fine)
    expect(s.seen.length).toBeGreaterThan(2);
    expect(stages[stages.length - 1]).toBe("rotate");
    expect(c.rotationsDue()).toEqual([s.shared[0]]);
    // once per unlock: a second call does nothing
    const n = s.seen.length;
    await c.rotateDue();
    expect(s.seen.length).toBe(n);
  });
});

describe("the carried copy after a write (#3353)", () => {
  it("a write after the sign-in drops what the answer carried: the next sync asks the server", async () => {
    const s = await fakeServer({ first: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    await c.login(EMAIL, PASSWORD);
    // any request that is not a GET (here one the fake server does not know) ends the carried copy
    await c.putItem(newId(), 0, { title: "new" }).catch(() => {});
    s.seen.length = 0;
    await c.sync();
    expect(s.seen).toEqual(["GET /api/sync", "GET /api/sync", "GET /api/sync"]);
  });
});

describe("a sync reads the vaults side by side (#3652)", () => {
  it("3 vaults are asked at the same time, and the list comes back in the vaults' order, as one by one did", async () => {
    const s = await fakeServer({ first: false });
    const c = new CapClient(BASE);
    let open = 0, most = 0;
    c.fetch = async (input, init) => {
      const sync = new URL(String(input)).pathname === "/api/sync";
      if (sync) most = Math.max(most, ++open);
      try {
        if (sync) await new Promise((r) => setTimeout(r, 20));
        return await s.fetch(input, init);
      } finally {
        if (sync) open--;
      }
    };
    await c.login(EMAIL, PASSWORD);
    const r = await c.sync();
    expect(most).toBe(3);
    expect(r.items).toHaveLength(12);
    // own vault first, then the shared ones in the order the server listed them
    expect(r.items.map((i) => i.vault_id)).toEqual([...Array(4).fill(s.accountId), ...Array(4).fill(s.shared[0]), ...Array(4).fill(s.shared[1])]);
    expect(Object.keys(r.cursors).sort()).toEqual([s.accountId, ...s.shared].sort());
    // a vault whose read fails fails the whole sync, as before
    const bad = new CapClient(BASE);
    bad.fetch = async (input, init) => (new URL(String(input)).searchParams.get("vault") === s.shared[1] ? new Response("{}", { status: 500 }) : s.fetch(input, init));
    await bad.login(EMAIL, PASSWORD);
    await expect(bad.sync()).rejects.toThrow();
  });
});
