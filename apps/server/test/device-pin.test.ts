// #5169: a session its device keeps, and the 4-digit passcode of a device (src/routes/devicepin.ts).
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient } from "@cap/core";
import { makeProof, PROOF_HEADER } from "@cap/core/proof";
import { POLICY } from "../src/config.ts";

const baseUrl = inject("baseUrl");
spreadIps();
const pw = "device pin test master password, long enough";

async function signedIn(bind = true) {
  const email = `pin-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const a = new CapClient(baseUrl);
  a.bindSessions = bind;
  await a.register(email, pw);
  await a.login(email, pw);
  return { a, email };
}
async function call(a: CapClient, method: string, path: string, body?: unknown) {
  const text = body === undefined ? null : JSON.stringify(body);
  const url = `${baseUrl}${path}`;
  const headers: Record<string, string> = { authorization: `Bearer ${a.token}` };
  if (text !== null) headers["content-type"] = "application/json";
  if (a.sessionKey) headers[PROOF_HEADER] = await makeProof(a.sessionKey.privateKey, method, url, text === null ? null : new TextEncoder().encode(text));
  const r = await fetch(url, { method, headers, ...(text === null ? {} : { body: text }) });
  return { status: r.status, body: (await r.json()) as Record<string, unknown> };
}
const V = (n: number) => btoa(String.fromCharCode(...new Uint8Array(32).fill(n))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

describe("kept session and device passcode", () => {
  it("a bound session is kept, and a renewal keeps it", async () => {
    const { a, email } = await signedIn();
    expect(await call(a, "POST", "/api/session/keep", { keep: true })).toMatchObject({ status: 200, body: { keep: true, idle_timeout_ms: POLICY.keepIdleMs } });
    const ak = a.exportSession()!.ak;
    const r = await call(a, "POST", "/api/session/renew", { ak });
    expect(r).toMatchObject({ status: 200, body: { idle_timeout_ms: POLICY.keepIdleMs, bound: true } });
    a.token = r.body.token as string;
    expect(await call(a, "POST", "/api/session/keep", { keep: false })).toMatchObject({ body: { idle_timeout_ms: POLICY.sessionIdleMs } });
    expect(await call(a, "POST", "/api/session/keep", {})).toMatchObject({ status: 400 });
    expect(email).toContain("@");
  });

  it("a session without a device key gets neither", async () => {
    const { a } = await signedIn(false);
    expect((await call(a, "POST", "/api/session/keep", { keep: true })).status).toBe(403);
    expect((await call(a, "POST", "/api/device-pin", { verifier: V(1) })).status).toBe(403);
    expect((await call(a, "POST", "/api/device-pin/open", { id: "x".repeat(43), verifier: V(1) })).status).toBe(403);
  });

  it("the right passcode gives the secret, a right one clears the count, five wrong in a row end it", async () => {
    const { a } = await signedIn();
    const { id, secret } = (await call(a, "POST", "/api/device-pin", { verifier: V(1) })).body as { id: string; secret: string };
    const open = (n: number) => call(a, "POST", "/api/device-pin/open", { id, verifier: V(n) });
    expect(await open(1)).toMatchObject({ status: 200, body: { secret } });
    for (let left = 4; left >= 1; left--) {
      const r = await open(2);
      expect(r).toMatchObject({ status: 403, body: { left } });
      expect(r.body.secret).toBeUndefined();
    }
    expect((await open(1)).status).toBe(200);
    for (let i = 0; i < 4; i++) expect((await open(2)).status).toBe(403);
    expect(await open(2)).toMatchObject({ status: 410, body: { left: 0 } });
    expect(await open(1)).toMatchObject({ status: 410 });
  });

  it("parallel wrong tries are not checked more than five times", async () => {
    const { a } = await signedIn();
    const { id } = (await call(a, "POST", "/api/device-pin", { verifier: V(1) })).body as { id: string };
    const all = await Promise.all(Array.from({ length: 12 }, () => call(a, "POST", "/api/device-pin/open", { id, verifier: V(3) })));
    expect(all.filter((r) => r.status === 403)).toHaveLength(4);
    expect((await call(a, "POST", "/api/device-pin/open", { id, verifier: V(1) })).status).toBe(410);
  });

  it("another account cannot open or remove it; the owner removes it", async () => {
    const { a } = await signedIn();
    const { a: b } = await signedIn();
    const { id } = (await call(a, "POST", "/api/device-pin", { verifier: V(1) })).body as { id: string };
    expect((await call(b, "POST", "/api/device-pin/open", { id, verifier: V(1) })).status).toBe(410);
    expect((await call(b, "DELETE", `/api/device-pin/${id}`)).status).toBe(404);
    expect((await call(a, "DELETE", `/api/device-pin/${id}`)).status).toBe(200);
    expect((await call(a, "POST", "/api/device-pin/open", { id, verifier: V(1) })).status).toBe(410);
  });
});
