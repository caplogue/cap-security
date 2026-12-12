// ASVS V7.2.4 (#1476): the unlock after a lock is a re-authentication. The master password goes to the server
// again (POST /api/session/renew), the session gets a new token and the old token gets 401. A wrong password
// changes nothing, and a bound session stays bound to the same device key.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, type ItemBody, newId } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "session renew test master password, long enough";

async function signedIn(bind: boolean): Promise<{ a: CapClient; email: string }> {
  const email = `renew-${bind ? "b" : "u"}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const a = new CapClient(baseUrl);
  a.bindSessions = bind;
  await a.register(email, pw);
  await a.login(email, pw);
  return { a, email };
}

const account = (token: string) => fetch(`${baseUrl}/api/account`, { headers: { authorization: `Bearer ${token}` } });

describe("session token renewed at unlock (ASVS V7.2.4)", () => {
  it("unlock gives a new token; the old one gets 401; the vault still works", async () => {
    const { a, email } = await signedIn(false);
    const before = a.token!;
    expect((await account(before)).status).toBe(200);
    a.lock();
    await a.unlock(email, pw);
    expect(a.token).toBeTruthy();
    expect(a.token).not.toBe(before);
    expect((await account(before)).status).toBe(401);
    expect((await account(a.token!)).status).toBe(200);
    await a.putItem(newId(), 0, { title: "after renew" } satisfies ItemBody);
    expect((await a.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);
    // the device list shows one session, not two
    expect((await a.listSessions()).sessions).toHaveLength(1);
  });

  it("a bound session stays bound to the same key after the renewal", async () => {
    const { a, email } = await signedIn(true);
    const before = a.token!;
    const key = a.sessionKey;
    a.lock();
    await a.unlock(email, pw);
    expect(a.token).not.toBe(before);
    expect(a.sessionKey).toBe(key);
    // without the proof the new token is refused, with it the vault reads
    const r = await account(a.token!);
    expect(r.status).toBe(401);
    expect(await r.json()).toMatchObject({ error: "proof required" });
    await expect(a.sync()).resolves.toBeTruthy();
  });

  it("a wrong password at unlock sends nothing and keeps the token", async () => {
    const { a, email } = await signedIn(false);
    const before = a.token!;
    a.lock();
    await expect(a.unlock(email, "not the master password at all, wrong")).rejects.toThrow();
    expect(a.token).toBe(before);
    expect((await account(before)).status).toBe(200);
  });

  it("the endpoint refuses a wrong AK with 403 and the session goes on", async () => {
    const { a } = await signedIn(false);
    const t = a.token!;
    const r = await fetch(`${baseUrl}/api/session/renew`, {
      method: "POST",
      headers: { authorization: `Bearer ${t}`, "content-type": "application/json" },
      body: JSON.stringify({ ak: "A".repeat(43) }),
    });
    expect(r.status).toBe(403);
    expect((await account(t)).status).toBe(200);
  });

  it("renewOnUnlock off (command line, local MCP) keeps the token", async () => {
    const { a, email } = await signedIn(false);
    const before = a.token!;
    a.lock();
    a.renewOnUnlock = false;
    await a.unlock(email, pw);
    expect(a.token).toBe(before);
    expect((await account(before)).status).toBe(200);
  });
});
