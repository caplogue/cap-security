// End-to-end: the real Worker (wrangler dev, local D1) driven by packages/core as the client.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, DEFAULT_KDF, isKdfOnLadder, type ItemBody, newId, newRecoveryCode, newVaultKey, toB64url, wrap } from "@cap/core";
import { readFileSync } from "node:fs";
import { join } from "node:path";
// the CSP report address of this build (empty in an edition that reports nowhere)
const CSP_REPORT = /const CSP_REPORT = "([^"]*)"/.exec(readFileSync(join(__dirname, "../src/index.ts"), "utf8"))![1]!;
const expectReport = (csp: string | null) => (CSP_REPORT ? expect(csp).toContain(`report-uri ${CSP_REPORT}`) : expect(csp).not.toContain("report-uri"));

const baseUrl = inject("baseUrl");

/** Reads the local D1 the Worker under test is using. */
function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const email = `user-${Date.now()}@example.test`;
const oldPw = "first master password, long enough";
const newPw = "second master password, even longer";

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(baseUrl + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

const recoveryCodeLike = () => newRecoveryCode().code;

describe("vault flow", () => {
  const ids = [newId(), newId(), newId()];

  it("register → login → items → stale write → change password → re-login", async () => {
    const a = new CapClient(baseUrl);
    const { recoveryCode } = await a.register(email, oldPw);
    expect(recoveryCode).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{1,4})+$/);

    await a.login(email, oldPw);
    expect(a.token).toMatch(/^[A-Za-z0-9_-]{43}$/);

    // add 3 items
    const revs: Record<string, number> = {};
    for (const [i, id] of ids.entries()) {
      revs[id] = await a.putItem(id, 0, { title: `Site ${i}`, username: `u${i}`, password: `secret-${i}` } satisfies ItemBody);
      expect(revs[id]).toBe(1);
    }

    // sync
    const s1 = await a.sync();
    expect(s1.items).toHaveLength(3);
    expect(s1.items.map((x) => x.body?.title).sort()).toEqual(["Site 0", "Site 1", "Site 2"]);

    // update one item, then try again with the stale revision → 409
    const target = ids[1]!;
    expect(await a.putItem(target, 1, { title: "Site 1", username: "u1", password: "rotated" })).toBe(2);
    expect(await status(a.putItem(target, 1, { title: "Site 1", username: "u1", password: "lost update" }))).toBe(409);
    // creating an existing id is also a conflict
    expect(await status(a.putItem(target, 0, { title: "dup" }))).toBe(409);

    // incremental sync returns only the change
    const s2 = await a.sync(s1.cursor);
    expect(s2.items.map((x) => [x.id, x.revision, x.body?.password])).toEqual([[target, 2, "rotated"]]);

    // tombstone (監査 T-09: through the trash, so two revisions on)
    expect(await a.deleteItem(ids[2]!, 1)).toBe(3);
    const s3 = await a.sync(s2.cursor);
    expect(s3.items).toMatchObject([{ id: ids[2], deleted: true, body: null }]);

    // change master password (re-wraps VK only)
    await a.changePassword(newPw);

    // log in with the new password, items still decrypt
    const b = new CapClient(baseUrl);
    await b.login(email, newPw);
    const all = await b.sync();
    const live = all.items.filter((x) => !x.deleted);
    expect(live).toHaveLength(2);
    expect(live.find((x) => x.id === target)?.body?.password).toBe("rotated");
    expect(live.find((x) => x.id === ids[0])?.body?.password).toBe("secret-0");

    // the old password no longer works
    expect(await status(new CapClient(baseUrl).login(email, oldPw))).toBe(401);

    // the session that changed the password survives; logout ends it
    await a.logout();
    expect(await status(new CapClient(baseUrl, b.token).logout())).toBe(0);
  });

  it("rejects a KDF downgrade on password change", async () => {
    const c = new CapClient(baseUrl);
    await c.login(email, newPw);
    // Bypass the client-side guard to hit the server check directly.
    const r = await post(
      "/api/account/password",
      { ak: toB64url(new Uint8Array(32)), new_ak: toB64url(new Uint8Array(32)), new_salt: toB64url(new Uint8Array(16)),
        new_kdf: { m: 32768, t: 3, p: 4 }, new_wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "x") },
      { authorization: `Bearer ${c.token}` },
    );
    expect(r.status).toBe(400);
  });
});

describe("recovery code", () => {
  const rEmail = `rec-${Date.now()}@example.test`;
  const pw1 = "recovery test password one";
  const pw2 = "recovery test password two, new";

  it("recovers the vault, sets a new password and rotates the code", async () => {
    const a = new CapClient(baseUrl);
    const { recoveryCode } = await a.register(rEmail, pw1);
    await a.login(rEmail, pw1);
    const id = newId();
    await a.putItem(id, 0, { title: "Kept", password: "survives recovery" });
    await a.logout();

    // wrong code → 401, nothing changes
    const wrong = new CapClient(baseUrl);
    expect(await status(wrong.recover(rEmail, recoveryCodeLike(), pw2))).toBe(401);

    const b = new CapClient(baseUrl);
    const { recoveryCode: next, unlocked } = await b.recover(rEmail, recoveryCode, pw2);
    expect(unlocked).toBe(true);
    expect(next).not.toBe(recoveryCode);
    const s = await b.sync();
    expect(s.items.find((x) => x.id === id)?.body?.password).toBe("survives recovery");

    expect(await status(new CapClient(baseUrl).login(rEmail, pw1))).toBe(401); // old password gone
    expect(await status(new CapClient(baseUrl).recover(rEmail, recoveryCode, "another password 123"))).toBe(401); // old code gone
    await new CapClient(baseUrl).login(rEmail, pw2);
    // the new code works
    const c = new CapClient(baseUrl);
    await c.recover(rEmail, next, pw1);
    await c.login(rEmail, pw1);
  });

  it("answers unknown emails like a wrong code", async () => {
    expect(await status(new CapClient(baseUrl).recover("ghost@example.test", recoveryCodeLike(), pw2))).toBe(401);
  });
});

describe("passkey endpoints", () => {
  it("need a session to register, and give unknown emails a stable fake credential", async () => {
    expect((await post("/api/passkeys/register/options", {})).status).toBe(401);
    const one = await (await post("/api/passkey/login/options", { email: "nobody@example.test" })).json();
    const two = await (await post("/api/passkey/login/options", { email: "nobody@example.test" })).json();
    expect(Object.keys(one.prf_salts)).toHaveLength(1);
    expect(one.prf_salts).toEqual(two.prf_salts);
    // the made-up credential says how it is reached, as a real one does (never "smart-card")
    expect(one.options.allowCredentials).toEqual(two.options.allowCredentials);
    expect([["nfc", "usb"], ["hybrid", "internal"]]).toContainEqual(one.options.allowCredentials[0].transports);
    expect(one.challenge_id).not.toBe(two.challenge_id);
    // a challenge is single use and a bogus assertion fails
    const bogus = { id: Object.keys(one.prf_salts)[0], rawId: Object.keys(one.prf_salts)[0], type: "public-key", response: {}, clientExtensionResults: {} };
    expect((await post("/api/passkey/login", { challenge_id: one.challenge_id, credential: bogus })).status).toBe(401);
    expect((await post("/api/passkey/login", { challenge_id: one.challenge_id, credential: bogus })).status).toBe(400);
  });
});

describe("audit and sessions", () => {
  const aEmail = `audit-${Date.now()}@example.test`;
  const pw = "audit and sessions password";

  it("logs item writes and deletes without item ids", async () => {
    const a = new CapClient(baseUrl);
    await a.register(aEmail, pw);
    await a.login(aEmail, pw);
    const id = newId();
    await a.putItem(id, 0, { title: "audited" });
    await a.putItem(id, 1, { title: "audited 2" });
    await a.deleteItem(id, 2);
    const rows = sql<{ kind: string; account_id: string }>(
      `SELECT kind, account_id FROM audit WHERE account_id = '${a.accountId}' AND kind LIKE 'item_%' ORDER BY id`,
    );
    expect(rows.map((r) => r.kind)).toEqual(["item_put", "item_put", "item_trash", "item_delete"]);
    const cols = sql<{ name: string }>("SELECT name FROM pragma_table_info('audit')").map((r) => r.name);
    expect(cols.sort()).toEqual(["a_mac", "account_id", "at", "i_mac", "id", "ip", "kind", "mac", "prev_mac"]);
    const all = JSON.stringify(sql("SELECT * FROM audit"));
    expect(all).not.toContain(id);
  });

  it("lists sessions and revokes one or all others", async () => {
    const a = new CapClient(baseUrl);
    const b = new CapClient(baseUrl);
    const c = new CapClient(baseUrl);
    for (const x of [a, b, c]) await x.login(aEmail, pw);
    const { sessions } = await a.listSessions();
    expect(sessions.length).toBeGreaterThanOrEqual(3);
    expect(sessions.filter((s) => s.current)).toHaveLength(1);
    expect(sessions.every((s) => /^[0-9a-f]{64}$/.test(s.id))).toBe(true);

    // revoke b by id (seen from a)
    const bId = (await b.listSessions()).sessions.find((s) => s.current)!.id;
    expect(await a.revokeSessions(aEmail, pw, bId)).toBe(1);
    expect(await status(b.listSessions())).toBe(401);
    expect(await status(a.revokeSessions(aEmail, pw, bId))).toBe(404);
    // revoke every other session: c goes, a stays
    expect(await a.revokeSessions(aEmail, pw)).toBeGreaterThanOrEqual(1);
    expect(await status(c.listSessions())).toBe(401);
    expect((await a.listSessions()).sessions).toHaveLength(1);
  });

  it("ASVS V7.5.2: signing other sessions out needs the master password", async () => {
    const a = new CapClient(baseUrl);
    const b = new CapClient(baseUrl);
    for (const x of [a, b]) await x.login(aEmail, pw);
    const bId = (await b.listSessions()).sessions.find((s) => s.current)!.id;
    const call = (method: string, path: string, body?: unknown) =>
      fetch(baseUrl + path, {
        method,
        headers: { authorization: `Bearer ${a.token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    // the session alone is no longer enough: the old DELETE and a revoke without ak are 400
    expect((await call("DELETE", "/api/sessions")).status).toBe(400);
    expect((await call("DELETE", `/api/sessions/${bId}`)).status).toBe(400);
    expect((await call("POST", "/api/sessions/revoke", {})).status).toBe(400);
    expect((await call("POST", "/api/sessions/revoke", { id: bId })).status).toBe(400);
    // a wrong master password is 403
    expect(await status(a.revokeSessions(aEmail, "not the master password, but long enough", bId))).toBe(403);
    expect(await status(a.revokeSessions(aEmail, "not the master password, but long enough"))).toBe(403);
    expect(await status(b.listSessions())).toBe(0); // b is still signed in
    expect(await a.revokeSessions(aEmail, pw, bId)).toBe(1);
    expect(await status(b.listSessions())).toBe(401);
  });

  it("rejects a session id from another account", async () => {
    const x = new CapClient(baseUrl);
    await x.login(aEmail, pw);
    const xId = (await x.listSessions()).sessions.find((s) => s.current)!.id;
    const oEmail = `owner2-${Date.now()}@example.test`;
    const o = new CapClient(baseUrl);
    await o.register(oEmail, pw);
    await o.login(oEmail, pw);
    expect(await status(o.revokeSessions(oEmail, pw, xId))).toBe(404);
    expect(await status(x.listSessions())).toBe(0);
  });
});

describe("server hardening", () => {
  it("prelogin returns a stable fake salt for unknown emails", async () => {
    const one = await (await post("/api/prelogin", { email: "nobody@example.test" })).json();
    const two = await (await post("/api/prelogin", { email: "NOBODY@example.test " })).json();
    expect(one).toEqual(two);
    expect(isKdfOnLadder(one.kdf)).toBe(true);
    expect(one.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("requires a session and If-Match", async () => {
    expect((await fetch(`${baseUrl}/api/sync`)).status).toBe(401);
    const c = new CapClient(baseUrl);
    await c.login(email, newPw);
    const r = await fetch(`${baseUrl}/api/items/${newId()}`, {
      method: "PUT",
      headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json" },
      body: "{}",
    });
    expect(r.status).toBe(428);
  });

  it("sets security headers", async () => {
    const r = await fetch(`${baseUrl}/api/health`);
    expect(r.headers.get("strict-transport-security")).toContain("max-age=");
    expect(r.headers.get("content-security-policy")).toContain("default-src 'none'");
    expectReport(r.headers.get("content-security-policy"));
    if (CSP_REPORT) expect(r.headers.get("reporting-endpoints")).toContain("login-guard=");
    else expect(r.headers.get("reporting-endpoints")).toBeNull();
    expect(r.headers.get("x-content-type-options")).toBe("nosniff");
    expect(r.headers.get("x-frame-options")).toBe("DENY");
  });

  it("names the charset of the web app's text assets (ASVS V4.1.1)", async () => {
    for (const p of ["/", "/app.js", "/app.css"]) {
      const r = await fetch(`${baseUrl}${p}`);
      expect(r.status).toBe(200);
      expect(r.headers.get("content-type")).toMatch(/charset=utf-8/i);
      await r.arrayBuffer();
    }
  });

  it("rate-limits failed logins per email + IP", async () => {
    const victim = `rl-${Date.now()}@example.test`;
    const codes: number[] = [];
    for (let i = 0; i < 12; i++) {
      codes.push((await post("/api/login", { email: victim, ak: toB64url(crypto.getRandomValues(new Uint8Array(32))) })).status);
    }
    expect(codes.slice(0, 10).every((c) => c === 401)).toBe(true);
    expect(codes.slice(10)).toEqual([429, 429]);
  });

  // Keep these last: they use up this IP's prelogin / register budget.
  it("rate-limits registration per IP", async () => {
    const codes: number[] = [];
    for (let i = 0; i < 12; i++) codes.push((await post("/api/register", {})).status);
    const first = codes.indexOf(429);
    expect(first).toBeGreaterThan(-1);
    expect(codes.slice(0, first).every((c) => c === 400)).toBe(true);
    expect(codes.slice(first).every((c) => c === 429)).toBe(true);
  });

  it("rate-limits prelogin per IP", async () => {
    const codes: number[] = [];
    for (let i = 0; i < 110; i++) codes.push((await post("/api/prelogin", { email: `p${i}@example.test` })).status);
    const first = codes.indexOf(429);
    expect(first).toBeGreaterThan(-1);
    expect(codes.slice(0, first).every((c) => c === 200)).toBe(true);
    expect(codes.slice(first).every((c) => c === 429)).toBe(true);
    // passkey options share the same budget
    expect((await post("/api/passkey/login/options", { email: "x@example.test" })).status).toBe(429);
  });
});
