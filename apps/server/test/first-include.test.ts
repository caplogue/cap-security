// #3352: a sign-in that sends `include` gets, in the same answer, what the app reads right after it
// (src/first.ts): first.vaults = GET /api/vaults, first.status = GET /api/account, first.sync[<vault>] =
// the first page of GET /api/sync?vault=<vault>&trash=1.
// - without `include` the answer is what it was
// - with it, each part is the body its GET gives the same session
// - a second step that is still open, and a failure, carry nothing
// - a vault that does not fit POLICY.firstSyncRows gets only `next`
// - a machine key gets its one vault and nothing else; an enroll-only session gets nothing
// The Worker runs in-process on node:sqlite (test/sqlite-d1.ts).
import { createHmac } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CapClient, newId, type SecondFactorHandler } from "@cap/core";
import { POLICY } from "../src/config.ts";
import { includeOf } from "../src/first.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";
import { SoftKey } from "./softkey.ts";

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const pw = "first include test master password, long enough";
const ALL = ["vaults", "sync", "status"];
const SIGN_IN = ["/api/login", "/api/login/2fa", "/api/service-accounts/login", "/api/session/renew", "/api/passkey/login"];

function suite(vars: Record<string, string> = {}) {
  const w = inProcess(vars);
  /**
   * what `include` the sign-in routes are sent: null = none (the client's own `include`, #3353, is taken out),
   * undefined = the body as it was sent (the test's own requests), anything else = that value
   */
  let include: unknown = undefined;
  w.hook.extra = (path) => (include !== undefined && SIGN_IN.includes(path) ? { include: include === null ? undefined : include } : null);
  const get = async (path: string, token: string) => {
    const r = await w.call(ORIGIN + path, { headers: { authorization: `Bearer ${token}` } });
    return { status: r.status, body: (await r.json()) as Json };
  };
  const account = async (tag: string) => {
    const email = `first-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    const c = new CapClient(ORIGIN);
    include = null;
    await c.register(email, pw);
    await c.login(email, pw);
    include = undefined;
    return { c, email };
  };
  const signIn = async (email: string, inc: unknown, opts: { secondFactor?: SecondFactorHandler } = {}) => {
    include = inc;
    const c = new CapClient(ORIGIN);
    try {
      await c.login(email, pw, opts);
    } finally {
      include = undefined;
    }
    return c;
  };
  return { w, get, account, signIn, setInclude: (v: unknown) => void (include = v) };
}

function b32dec(s: string): Buffer {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of s.replace(/=+$/, "").toUpperCase()) bits += A.indexOf(ch).toString(2).padStart(5, "0");
  const out: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
function totp(secret: string): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
  const h = createHmac("sha1", b32dec(secret)).update(msg).digest();
  const o = h[19]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
}

/** A soft key that says the user was verified (a passkey sign-in asks for that). */
function passkey(): SoftKey {
  const k = new SoftKey() as unknown as { authData: (rp: string, flags: number, attested: boolean) => Uint8Array };
  const plain = k.authData.bind(k);
  k.authData = (rp, flags, attested) => plain(rp, flags | 0x04, attested);
  return k as unknown as SoftKey;
}

describe("a sign-in's answer with `include` (#3352)", () => {
  const s = suite();
  beforeAll(() => s.w.install());
  afterAll(() => s.w.restore());
  const { w } = s;
  const answer = (path = "/api/login") => w.last(w.got, path);

  it("the parts asked for: known names of a short list, anything else is nothing", () => {
    expect(includeOf(ALL)).toEqual(ALL);
    expect(includeOf(["sync", "sync", "nope", 3])).toEqual(["sync"]);
    for (const v of [undefined, null, "vaults", 1, {}, [], ["x"], Array(9).fill("vaults")]) expect(includeOf(v)).toEqual([]);
  });

  it("without `include` the answer is what it was; with it, `first` is the body of the three GETs", async () => {
    const o = await s.account("plain");
    const team = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "personal", password: "p" });
    const gone = newId();
    await o.c.putItem(gone, 0, { title: "to the trash", password: "t" });
    await o.c.trashItem(gone, 1);
    await o.c.putItem(newId(), 0, { title: "team", password: "q" }, team);

    await s.signIn(o.email, null);
    const plain = answer();
    expect(plain.status).toBe(200);
    expect(Object.keys(plain.body).sort()).toEqual(["account_id", "bound", "expires_at", "idle_timeout_ms", "server_time", "token", "wrapped_vk"]);
    // things that are not a list of known names are no `include`
    for (const inc of [[], "vaults", ["nope"], { vaults: true }]) {
      await s.signIn(o.email, inc);
      expect(Object.keys(answer().body).sort()).toEqual(Object.keys(plain.body).sort());
    }

    await s.signIn(o.email, ALL);
    const full = answer().body;
    expect(Object.keys(full).sort()).toEqual([...Object.keys(plain.body), "first"].sort());
    const { first, ...rest } = full;
    for (const k of ["account_id", "wrapped_vk", "bound", "idle_timeout_ms"]) expect(rest[k]).toEqual(plain.body[k]);
    expect(Object.keys(first).sort()).toEqual(["status", "sync", "vaults"]);
    expect(first.vaults).toEqual((await s.get("/api/vaults", full.token)).body);
    expect(first.status).toEqual((await s.get("/api/account", full.token)).body);
    const ids = first.vaults.vaults.map((v: Json) => v.id);
    expect(ids.length).toBe(2);
    expect(Object.keys(first.sync).sort()).toEqual([...ids].sort());
    for (const id of ids) expect(first.sync[id]).toEqual((await s.get(`/api/sync?vault=${id}&since=0&trash=1`, full.token)).body);
    // the trashed item comes with its ciphertext, as with ?trash=1
    const personal = first.sync[full.account_id].items as Json[];
    expect(personal.filter((i) => i.trashed).length).toBe(1);
    expect(personal.every((i) => i.body)).toBe(true);

    // only what was asked for
    await s.signIn(o.email, ["status"]);
    expect(Object.keys(answer().body.first)).toEqual(["status"]);
    await s.signIn(o.email, ["sync"]);
    expect(Object.keys(answer().body.first)).toEqual(["sync"]);
    expect(Object.keys(answer().body.first.sync).sort()).toEqual([...ids].sort());
  });

  it("a failure carries nothing", async () => {
    const o = await s.account("fail");
    s.setInclude(ALL);
    const c = new CapClient(ORIGIN);
    await expect(c.login(o.email, pw + "x")).rejects.toThrow();
    s.setInclude(undefined);
    expect(answer()).toEqual({ status: 401, body: { error: "invalid credentials" } });
    expect(w.last(w.sent, "/api/login").include).toEqual(ALL);
  });

  it("a second step that is still open carries nothing; the answer that ends it carries `first`", async () => {
    const o = await s.account("second");
    const { secret } = await o.c.setupTotp(o.email, pw);
    const backup = await o.c.enableTotp(totp(secret));
    const c = await s.signIn(o.email, ALL, { secondFactor: async (step) => step.finishCode("backup", backup[0]!) });
    const open = answer("/api/login");
    expect(open.status).toBe(200);
    expect(open.body.second_factor).toBeTruthy();
    expect(open.body.first).toBeUndefined();
    expect(open.body.token).toBeUndefined();
    const done = answer("/api/login/2fa");
    expect(done.status).toBe(200);
    expect(Object.keys(done.body.first).sort()).toEqual(["status", "sync", "vaults"]);
    expect(done.body.first.vaults).toEqual((await s.get("/api/vaults", done.body.token)).body);
    // a wrong code: nothing
    s.setInclude(ALL);
    await expect(new CapClient(ORIGIN).login(o.email, pw, { secondFactor: async (step) => step.finishCode("backup", "aaaa-bbbb-cccc") })).rejects.toThrow();
    s.setInclude(undefined);
    expect(answer("/api/login/2fa").body.first).toBeUndefined();
    expect(answer("/api/login/2fa").status).toBe(401);
    expect(c.token).toBe(done.body.token);
  });

  it("the unlock after a lock (session/renew): `first` for the renewed session, nothing when the password is wrong", async () => {
    const o = await s.account("renew");
    await s.signIn(o.email, null);
    const ak = w.last(w.sent, "/api/login").ak as string;
    const token = answer().body.token as string;
    const renew = (body: Json, t: string) => w.call(ORIGIN + "/api/session/renew", { method: "POST", headers: { authorization: `Bearer ${t}`, "content-type": "application/json" }, body: JSON.stringify(body) });
    const bad = await renew({ ak: ak.slice(0, -2) + (ak.endsWith("AA") ? "BB" : "AA"), include: ALL }, token);
    expect(bad.status).toBe(403);
    expect(await bad.json()).toEqual({ error: "invalid credentials" });
    const plain = (await (await renew({ ak }, token)).json()) as Json;
    expect(Object.keys(plain).sort()).toEqual(["bound", "expires_at", "idle_timeout_ms", "server_time", "token"]);
    const full = (await (await renew({ ak, include: ALL }, plain.token)).json()) as Json;
    expect(Object.keys(full).sort()).toEqual(["bound", "expires_at", "first", "idle_timeout_ms", "server_time", "token"]);
    expect(full.first.status).toEqual((await s.get("/api/account", full.token)).body);
    expect(full.first.vaults).toEqual((await s.get("/api/vaults", full.token)).body);
    expect(full.first.sync[full.first.status.account_id]).toEqual((await s.get("/api/sync?trash=1", full.token)).body);
  });

  it("a passkey sign-in: the same", async () => {
    const o = await s.account("passkey");
    const key = passkey();
    const ch = await o.c.passkeyRegistrationOptions(o.email, pw);
    await o.c.addPasskey(ch.challenge_id, key.create(ch.options as Json), crypto.getRandomValues(new Uint8Array(32)));
    const post = async (path: string, body: Json) => {
      const r = await w.call(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      return { status: r.status, body: (await r.json()) as Json };
    };
    const signIn = async (extra: Json) => {
      const opt = (await post("/api/passkey/login/options", { email: o.email })).body;
      return post("/api/passkey/login", { challenge_id: opt.challenge_id, credential: key.get(opt.options as Json), ...extra });
    };
    const plain = await signIn({});
    expect(plain.status).toBe(200);
    expect(plain.body.first).toBeUndefined();
    const full = await signIn({ include: ALL });
    expect(full.status).toBe(200);
    expect(Object.keys(full.body).sort()).toEqual([...Object.keys(plain.body), "first"].sort());
    expect(full.body.first.vaults).toEqual((await s.get("/api/vaults", full.body.token)).body);
    expect(full.body.first.status).toEqual((await s.get("/api/account", full.body.token)).body);
    expect(full.body.first.sync[full.body.account_id]).toEqual((await s.get("/api/sync?trash=1", full.body.token)).body);
    // a signature that does not verify: nothing
    const opt = (await post("/api/passkey/login/options", { email: o.email })).body;
    const bad = await post("/api/passkey/login", { challenge_id: opt.challenge_id, credential: passkey().get(opt.options as Json), include: ALL });
    expect(bad.status).toBe(401);
    expect(bad.body.first).toBeUndefined();
  });

  it("a vault that does not fit the row limit gets only `next`; the ones that fit come whole", async () => {
    const o = await s.account("big");
    const me = w.store.rows<{ id: string }>("SELECT id FROM account WHERE email = ?", o.email)[0]!.id;
    const vaults: string[] = [];
    for (let i = 0; i < 5; i++) vaults.push(await o.c.createSharedVault());
    const fill = (vault: string, n: number) => {
      for (let i = 1; i <= n; i++)
        w.store.rows("INSERT INTO item (vault_id, id, account_id, revision, seq, wrapped_ik, body, updated_at) VALUES (?, ?, ?, 1, ?, 'ik', 'body', 1)", vault, `row${String(i).padStart(18, "0")}x`, me, i);
    };
    // first pages: personal 300, then 500 + 500 + 500 (of 600 each) = 1,800; the next 500 does not fit 2,000; the last 100 does
    expect(POLICY.firstSyncRows).toBe(2000);
    fill(me, 300);
    for (const v of vaults.slice(0, 4)) fill(v, 600);
    fill(vaults[4]!, 100);
    await s.signIn(o.email, ALL).catch(() => {});
    const first = answer().body.first as Json;
    const order = first.vaults.vaults.map((v: Json) => v.id) as string[];
    expect(order[0]).toBe(me);
    const sizes = order.map((id) => (first.sync[id].items ? first.sync[id].items.length : first.sync[id]));
    const skipped = order.filter((id) => !first.sync[id].items);
    expect(skipped.length).toBe(1);
    expect(first.sync[skipped[0]!]).toEqual({ vault_id: skipped[0], next: 0 });
    expect(sizes.filter((x) => typeof x === "number").reduce((a, b) => a + b, 0)).toBe(1900);
    // a vault with more than one page says so, as GET /api/sync does
    const paged = order.find((id) => first.sync[id].items?.length === 500)!;
    expect(first.sync[paged].has_more).toBe(true);
    expect(first.sync[paged]).toEqual((await s.get(`/api/sync?vault=${paged}&since=0&trash=1`, answer().body.token)).body);
  });

  it("a machine key gets its one vault and nothing else", async () => {
    const o = await s.account("owner");
    const team = await o.c.createSharedVault();
    const other = await o.c.createSharedVault();
    await o.c.putItem(newId(), 0, { title: "db", password: "s3cret-db" }, team);
    await o.c.putItem(newId(), 0, { title: "other", password: "nope" }, other);
    await o.c.putItem(newId(), 0, { title: "personal", password: "nope" });
    const made = await o.c.createServiceAccount("pc", o.email, pw, { kind: "machine", days: 30, vaults: [{ vaultId: team, role: "read" }] });
    s.setInclude(ALL);
    const m = new CapClient(ORIGIN);
    await m.loginService(made.token);
    s.setInclude(undefined);
    const a = answer("/api/service-accounts/login").body;
    // no status: GET /api/account is not a machine key's to call
    expect(Object.keys(a.first).sort()).toEqual(["sync", "vaults"]);
    expect((await s.get("/api/account", a.token)).status).toBe(403);
    expect(a.first.vaults.vaults.map((v: Json) => v.id)).toEqual([team]);
    expect(Object.keys(a.first.sync)).toEqual([team]);
    expect(a.first.vaults).toEqual((await s.get("/api/vaults", a.token)).body);
    expect(a.first.sync[team]).toEqual((await s.get(`/api/sync?vault=${team}&since=0&trash=1`, a.token)).body);
    expect(JSON.stringify(a.first)).not.toContain(other);
    // and without `include` its answer is what it was (#3408: loginService sends include: ["vaults"] itself, so the
    // field is taken out on the way, as a client before it would send the request)
    s.setInclude(null);
    await new CapClient(ORIGIN).loginService(made.token);
    s.setInclude(undefined);
    expect(w.last(w.sent, "/api/service-accounts/login").include).toBeUndefined();
    expect(Object.keys(answer("/api/service-accounts/login").body).sort()).toEqual(["account_id", "bound", "expires_at", "idle_timeout_ms", "server_time", "token"]);
  });
});

describe("a sign-in's answer with `include`, second step required by the server (#3352)", () => {
  const s = suite({ REQUIRE_SECOND_FACTOR: "1" });
  beforeAll(() => s.w.install());
  afterAll(() => s.w.restore());

  it("an enroll-only session (it may only set up a second step) gets nothing of the vault", async () => {
    const email = `first-enroll-${Date.now()}@example.test`;
    const c = new CapClient(ORIGIN);
    await c.register(email, pw).catch(() => {});
    s.setInclude(ALL);
    await new CapClient(ORIGIN).login(email, pw).catch(() => {});
    s.setInclude(undefined);
    const a = s.w.last(s.w.got, "/api/login");
    expect(a.status).toBe(200);
    expect(a.body.second_factor_setup).toBeTruthy();
    expect(a.body.first).toBeUndefined();
    expect((await s.get("/api/vaults", a.body.token as string)).status).toBe(403);
  });
});
