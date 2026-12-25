// #3354 (点検書 P12・設計 D8): CapClient.onStage tells the time of each step of a sign-in and an unlock.
// A fake server in memory answers the few requests a password sign-in makes.
import { describe, expect, it } from "vitest";
import {
  CapClient,
  DEFAULT_KDF,
  deriveAuthKey,
  deriveKek,
  deriveMasterKey,
  encryptItem,
  generateAccountKeyPair,
  newId,
  newSalt,
  newVaultKey,
  toB64url,
  wrapPrivateKey,
  wrapVaultKey,
  type SecondFactorHandler,
  type StageExtra,
} from "../src/index.ts";

const EMAIL = "stage-test@example.com";
const PASSWORD = "correct horse battery staple 3354";
const BASE = "https://vault.example.test";

/** An account with a personal vault of `items` items; second: ask a second step at /api/login. */
async function fakeServer(opts: { items?: number; second?: boolean } = {}) {
  const accountId = newId();
  const salt = newSalt();
  const mk = await deriveMasterKey(PASSWORD, salt, DEFAULT_KDF);
  const ak = toB64url(await deriveAuthKey(mk));
  const vk = newVaultKey();
  const wrappedVk = await wrapVaultKey(await deriveKek(mk), vk, accountId);
  const kp = await generateAccountKeyPair();
  const wrappedSk = await wrapPrivateKey(vk, kp.privateKey, accountId);
  const rows: { id: string; revision: number; wrapped_ik: string; body: string; updated_at: number; deleted: boolean }[] = [];
  for (let i = 0; i < (opts.items ?? 3); i++) {
    const id = newId();
    rows.push({ id, revision: 1, ...(await encryptItem(vk, id, 1, { title: `item ${i}`, username: "u", password: "p" })), updated_at: 1, deleted: false });
  }
  const seen: string[] = [];
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cf-placement": "local-NRT" } });
  const fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const body = init?.body ? JSON.parse(String(init.body)) : {};
    seen.push(`${init?.method ?? "GET"} ${url.pathname}`);
    switch (url.pathname) {
      case "/api/prelogin":
        return json({ salt: toB64url(salt), kdf: DEFAULT_KDF });
      case "/api/login":
        if (body.ak !== ak) return json({ error: "invalid credentials" }, 401);
        if (opts.second) return json({ second_factor: { challenge_id: "c1", kinds: ["totp"], approve_url: `${BASE}/approve` } });
        return json({ token: "t1", account_id: accountId, wrapped_vk: wrappedVk });
      case "/api/login/2fa":
        await new Promise((ok) => setTimeout(ok, 20)); // the server's own time
        return json({ token: "t1", account_id: accountId, wrapped_vk: wrappedVk });
      case "/api/account":
        return json({ account_id: accountId, wrapped_vk: wrappedVk, email: EMAIL });
      case "/api/session/renew":
        return json({ token: "t2" });
      case "/api/vaults":
        return json({ public_key: toB64url(kp.publicKey), wrapped_private_key: wrappedSk, vaults: [{ id: accountId, kind: "personal", role: "owner" }] });
      case "/api/sync":
        return json({ cursor: rows.length, has_more: false, items: url.searchParams.get("since") === "0" ? rows : [] });
      default:
        return json({ error: "not found" }, 404);
    }
  };
  return { fetch, seen, accountId };
}

type Call = { name: string; ms: number; extra?: StageExtra };
function recorder(c: CapClient): Call[] {
  const calls: Call[] = [];
  c.onStage = (name, ms, extra) => calls.push({ name, ms, extra });
  return calls;
}

describe("onStage (#3354)", () => {
  it("a password sign-in and its first sync report prelogin, kdf, login, vaults, sync and decrypt, in that order", async () => {
    const s = await fakeServer({ items: 12 });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const calls = recorder(c);
    await c.login(EMAIL, PASSWORD);
    const { items } = await c.sync();
    expect(items).toHaveLength(12);
    expect(calls.map((x) => x.name)).toEqual(["prelogin", "kdf", "login", "vaults", "sync", "decrypt"]);
    for (const x of calls) {
      expect(Number.isInteger(x.ms)).toBe(true);
      expect(x.ms).toBeGreaterThanOrEqual(0);
    }
    const by = Object.fromEntries(calls.map((x) => [x.name, x]));
    // Argon2id 64 MiB is the slow local step
    expect(by.kdf.ms).toBeGreaterThan(0);
    expect(by.kdf.extra).toEqual({ rt: 0, kdf_m: DEFAULT_KDF.m, kdf_t: DEFAULT_KDF.t, kdf_p: DEFAULT_KDF.p });
    expect(by.prelogin.extra).toEqual({ rt: 1, place: "local-NRT" });
    expect(by.login.extra).toEqual({ rt: 1, place: "local-NRT" });
    expect(by.vaults.extra).toEqual({ rt: 1, place: "local-NRT", vaults: 1 });
    // #3353: no vault is due a rotation: rotateDue() has nothing to do and reports nothing
    await c.rotateDue();
    expect(calls.some((x) => x.name === "rotate")).toBe(false);
    // the item count goes as a power of ten, not exactly
    expect(by.sync.extra).toEqual({ rt: 1, place: "local-NRT", vaults: 1, items: 10 });
    expect(by.decrypt.extra).toEqual({ items: 10 });
  });

  it("an unlock with the session reports prelogin, kdf, renew, account and vaults", async () => {
    const s = await fakeServer();
    const c = new CapClient(BASE, "t0");
    c.fetch = s.fetch;
    const calls = recorder(c);
    await c.unlock(EMAIL, PASSWORD);
    expect(calls.map((x) => x.name)).toEqual(["prelogin", "kdf", "renew", "account", "vaults"]);
  });

  it("extra never carries the email, an id, a URL or an item's name", async () => {
    const s = await fakeServer({ items: 3 });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const calls = recorder(c);
    await c.login(EMAIL, PASSWORD);
    await c.sync();
    await c.unlock(EMAIL, PASSWORD);
    const text = JSON.stringify(calls);
    for (const bad of [EMAIL, "stage-test", s.accountId, BASE, "vault.example.test", "http", "item 0", "/api/"]) expect(text).not.toContain(bad);
    const allowed = new Set(["rt", "vaults", "items", "kdf_m", "kdf_t", "kdf_p", "failed", "place"]);
    for (const x of calls) {
      for (const [k, v] of Object.entries(x.extra ?? {})) {
        expect(allowed.has(k)).toBe(true);
        if (k === "place") expect(v).toMatch(/^[a-z]+(-[A-Z]{3})?$/);
        else expect(typeof v).toBe("number");
      }
    }
  });

  it("a placement header that is not a placement is dropped", async () => {
    const s = await fakeServer();
    const c = new CapClient(BASE);
    c.fetch = async (i, init) => {
      const r = await s.fetch(i, init);
      const h = new Headers(r.headers);
      h.set("cf-placement", `local-NRT ${EMAIL}`);
      return new Response(await r.text(), { status: r.status, headers: h });
    };
    const calls = recorder(c);
    await c.login(EMAIL, PASSWORD);
    expect(JSON.stringify(calls)).not.toContain(EMAIL);
    expect(calls.find((x) => x.name === "login")!.extra).toEqual({ rt: 1 });
  });

  it("without onStage the requests and the result are the same, and nothing is reported", async () => {
    const a = await fakeServer({ items: 5 });
    const plain = new CapClient(BASE);
    plain.fetch = a.fetch;
    expect(plain.onStage).toBeNull();
    await plain.login(EMAIL, PASSWORD);
    const r1 = await plain.sync();
    await plain.unlock(EMAIL, PASSWORD);

    const b = await fakeServer({ items: 5 });
    const timed = new CapClient(BASE);
    timed.fetch = b.fetch;
    recorder(timed);
    await timed.login(EMAIL, PASSWORD);
    const r2 = await timed.sync();
    await timed.unlock(EMAIL, PASSWORD);

    expect(a.seen).toEqual(b.seen);
    expect(r1.items.map((x) => x.body)).toEqual(r2.items.map((x) => x.body));
  });

  it("a callback that throws does not break the sign-in", async () => {
    const s = await fakeServer();
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    c.onStage = () => {
      throw new Error("boom");
    };
    await c.login(EMAIL, PASSWORD);
    expect((await c.sync()).items).toHaveLength(3);
  });

  it("the person's time in the second step is second_wait, apart from the server's part (second)", async () => {
    const s = await fakeServer({ second: true });
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const calls = recorder(c);
    const secondFactor: SecondFactorHandler = async (sf) => {
      await new Promise((ok) => setTimeout(ok, 300)); // typing the code
      return sf.finishCode("totp", "123456");
    };
    await c.login(EMAIL, PASSWORD, { secondFactor });
    expect(calls.map((x) => x.name)).toEqual(["prelogin", "kdf", "login", "second_wait", "second", "vaults"]);
    const wait = calls.find((x) => x.name === "second_wait")!;
    const second = calls.find((x) => x.name === "second")!;
    expect(wait.ms).toBeGreaterThanOrEqual(280);
    expect(second.ms).toBeGreaterThanOrEqual(15);
    expect(second.ms).toBeLessThan(280);
    expect(second.extra).toEqual({ rt: 1 });
  });

  it("a failed step is still reported, marked failed", async () => {
    const s = await fakeServer();
    const c = new CapClient(BASE);
    c.fetch = s.fetch;
    const calls = recorder(c);
    await expect(c.login(EMAIL, "wrong password")).rejects.toThrow();
    expect(calls.map((x) => x.name)).toEqual(["prelogin", "kdf", "login"]);
    expect(calls[2].extra).toMatchObject({ failed: 1, rt: 1 });
  });
});
