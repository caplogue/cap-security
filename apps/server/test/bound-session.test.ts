// Sessions bound to the device (監査 T-59, packages/core/src/proof.ts, src/http.ts requireSession).
// A client that signs in with a device key gets a session whose every request must carry x-cap-proof:
// a token copied to another device (no key, or another key) gets 401, and so does a proof older than 60 s.
// A client that sends no key (an app not updated yet) keeps working while SESSION_BINDING is "optional".
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, type ItemBody, newId } from "@cap/core";
import { makeProof, newSessionKey, PROOF_HEADER } from "@cap/core/proof";

const baseUrl = inject("baseUrl");
spreadIps();

const pw = "bound session test master password, long enough";

async function signedIn(bind: boolean): Promise<CapClient> {
  const email = `bound-${bind ? "y" : "n"}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const a = new CapClient(baseUrl);
  a.bindSessions = bind;
  await a.register(email, pw);
  await a.login(email, pw);
  return a;
}

const get = (a: CapClient, headers: Record<string, string> = {}) =>
  fetch(`${baseUrl}/api/account`, { headers: { authorization: `Bearer ${a.token}`, ...headers } });

describe("bound session", () => {
  it("the signing client reads and writes; the same token without a proof gets 401", async () => {
    const a = await signedIn(true);
    expect(a.sessionKey).not.toBeNull();
    expect(a.sessionKey!.privateKey.extractable).toBe(false);
    await a.putItem(newId(), 0, { title: "bound one" } satisfies ItemBody);
    expect((await a.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);

    const r = await get(a);
    expect(r.status).toBe(401);
    expect(await r.json()).toMatchObject({ error: "proof required" });
  });

  it("a token copied to another device (signing with another key) gets 401", async () => {
    const a = await signedIn(true);
    const other = await newSessionKey();
    const r = await get(a, { [PROOF_HEADER]: await makeProof(other.keys.privateKey, "GET", `${baseUrl}/api/account`, null) });
    expect(r.status).toBe(401);
    // a copied client with the token and a key of its own cannot sync either
    const b = new CapClient(baseUrl, a.token);
    b.sessionKey = other.keys;
    await expect(b.listSessions()).rejects.toMatchObject({ status: 401 });
    // the right key still goes through
    const ok = await get(a, { [PROOF_HEADER]: await makeProof(a.sessionKey!.privateKey, "GET", `${baseUrl}/api/account`, null) });
    expect(ok.status).toBe(200);
  });

  it("a proof older (or newer) than 60 seconds gets 401", async () => {
    const a = await signedIn(true);
    const key = a.sessionKey!.privateKey;
    const url = `${baseUrl}/api/account`;
    const old = await get(a, { [PROOF_HEADER]: await makeProof(key, "GET", url, null, Date.now() - 61_000) });
    expect(old.status).toBe(401);
    expect(await old.json()).toMatchObject({ error: "proof expired", server_time: expect.any(Number) });
    const ahead = await get(a, { [PROOF_HEADER]: await makeProof(key, "GET", url, null, Date.now() + 61_000) });
    expect(ahead.status).toBe(401);
    const fresh = await get(a, { [PROOF_HEADER]: await makeProof(key, "GET", url, null, Date.now() - 30_000) });
    expect(fresh.status).toBe(200);
  });

  it("a client whose clock is 5 minutes off corrects by the server's time and goes on", async () => {
    const a = await signedIn(true);
    (a as unknown as { clockSkew: number }).clockSkew = -5 * 60_000; // as if this device's clock jumped (sleep, a test clock)
    await a.putItem(newId(), 0, { title: "after a clock jump" } satisfies ItemBody);
    expect((await a.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);
  });

  it("a proof is for one method, path and body: reused on another gets 401", async () => {
    const a = await signedIn(true);
    const key = a.sessionKey!.privateKey;
    const proof = await makeProof(key, "GET", `${baseUrl}/api/account`, null);
    const other = await fetch(`${baseUrl}/api/sessions`, { headers: { authorization: `Bearer ${a.token}`, [PROOF_HEADER]: proof } });
    expect(other.status).toBe(401);
    // a body changed after signing
    const url = `${baseUrl}/api/logout`;
    const signed = await makeProof(key, "POST", url, "{}");
    const tampered = await fetch(url, {
      method: "POST",
      headers: { authorization: `Bearer ${a.token}`, "content-type": "application/json", [PROOF_HEADER]: signed },
      body: '{"x":1}',
    });
    expect(tampered.status).toBe(401);
    const right = await fetch(url, {
      method: "POST",
      headers: { authorization: `Bearer ${a.token}`, "content-type": "application/json", [PROOF_HEADER]: signed },
      body: "{}",
    });
    expect(right.status).toBe(200);
    // ASVS V14.3.1 (#1494): the sign-out tells the browser to drop this origin's HTTP cache
    expect(right.headers.get("clear-site-data")).toBe('"cache"');
  });

  it("an old client that sends no key keeps an unbound session (SESSION_BINDING=optional)", async () => {
    const a = await signedIn(false);
    expect(a.sessionKey).toBeNull();
    const r = await get(a);
    expect(r.status).toBe(200);
    await a.putItem(newId(), 0, { title: "unbound one" } satisfies ItemBody);
    expect((await a.sync()).items.filter((i) => !i.deleted)).toHaveLength(1);
  });

  it("a malformed session key is refused at sign-in", async () => {
    const r = await fetch(`${baseUrl}/api/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "nobody@example.test", ak: "A".repeat(43), session_key: { kty: "EC", crv: "P-384", x: "a", y: "b" } }),
    });
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "invalid session key" });
  });

  it("a kept session restores only with its key", async () => {
    const a = await signedIn(true);
    const kept = JSON.parse(JSON.stringify(a.exportSession()));
    expect(kept.bound).toBe(true);
    const without = new CapClient(baseUrl);
    expect(without.restoreSession(kept)).toBe(false);
    const withKey = new CapClient(baseUrl);
    expect(withKey.restoreSession(kept, a.sessionKey)).toBe(true);
    expect((await withKey.listSessions()).sessions.length).toBeGreaterThan(0);
  });
});
