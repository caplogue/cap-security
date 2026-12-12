// Scoped admin tokens and Cloudflare Access in front of /api/admin/* (監査 T-14).
// The inviteUrl server has ADMIN_TOKEN (every scope) and ADMIN_TOKENS: "helpdesk" (support only)
// and "old-invites" (invites, expired). The accessUrl server has ADMIN_ACCESS_AUD set.
import { createSign } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";

spreadIps();

const inviteUrl = inject("inviteUrl");
const accessUrl = inject("accessUrl");
const adminToken = inject("adminToken");

const call = (base: string, method: string, path: string, token: string | null, extra: Record<string, string> = {}) =>
  fetch(base + path, { method, headers: { ...(token === null ? {} : { authorization: `Bearer ${token}` }), ...extra } });

const b64u = (v: string | Buffer) => Buffer.from(v).toString("base64url");
function accessJwt(claims: Record<string, unknown>, kid = "a1") {
  const now = Math.floor(Date.now() / 1000);
  const body = { aud: [inject("accessAud")], iss: "https://capteam.cloudflareaccess.com", iat: now, exp: now + 300, email: "op@example.test", ...claims };
  const data = `${b64u(JSON.stringify({ alg: "RS256", kid, typ: "JWT" }))}.${b64u(JSON.stringify(body))}`;
  return `${data}.${b64u(createSign("RSA-SHA256").update(data).sign(inject("accessKey")))}`;
}

describe("admin: scoped tokens (ADMIN_TOKENS)", () => {
  it("a token reaches only the routes of its scope (403 elsewhere)", async () => {
    const t = inject("supportToken");
    expect((await call(inviteUrl, "GET", "/api/admin/support", t)).status).toBe(200);
    expect((await call(inviteUrl, "GET", "/api/admin/invites", t)).status).toBe(403);
    expect((await call(inviteUrl, "POST", "/api/admin/invites", t)).status).toBe(403);
    expect((await call(inviteUrl, "DELETE", "/api/admin/accounts/" + "a".repeat(26), t)).status).toBe(403);
  });

  it("an expired token is 401, even for its own scope", async () => {
    const r = await call(inviteUrl, "GET", "/api/admin/invites", inject("expiredToken"));
    expect(r.status).toBe(401);
  });

  it("ADMIN_TOKEN keeps every scope; a wrong token is 401", async () => {
    expect((await call(inviteUrl, "GET", "/api/admin/support", adminToken)).status).toBe(200);
    expect((await call(inviteUrl, "GET", "/api/admin/invites", adminToken)).status).toBe(200);
    expect((await call(inviteUrl, "GET", "/api/admin/invites", inject("supportToken") + "x")).status).toBe(401);
  });
});

describe("admin: Cloudflare Access (ADMIN_ACCESS_AUD)", () => {
  it("without the Access assertion the admin API is 403, even with ADMIN_TOKEN", async () => {
    expect((await call(accessUrl, "GET", "/api/admin/invites", adminToken)).status).toBe(403);
  });

  it("a wrong assertion is 403: other application, other team, expired, unknown key, bad signature", async () => {
    const now = Math.floor(Date.now() / 1000);
    const good = accessJwt({});
    const bad = [
      accessJwt({ aud: ["someone-else"] }),
      accessJwt({ iss: "https://other.cloudflareaccess.com" }),
      accessJwt({ exp: now - 600 }),
      accessJwt({}, "zz"),
      good.slice(0, -4) + (good.endsWith("AAAA") ? "BBBB" : "AAAA"),
      "not.a.jwt",
    ];
    for (const j of bad) {
      expect((await call(accessUrl, "GET", "/api/admin/invites", adminToken, { "cf-access-jwt-assertion": j })).status, j.slice(-12)).toBe(403);
    }
  });

  it("with a good assertion the token is still checked", async () => {
    const h = { "cf-access-jwt-assertion": accessJwt({}) };
    expect((await call(accessUrl, "GET", "/api/admin/invites", adminToken, h)).status).toBe(200);
    expect((await call(accessUrl, "GET", "/api/admin/invites", null, h)).status).toBe(401);
    expect((await call(accessUrl, "GET", "/api/admin/invites", adminToken + "x", h)).status).toBe(401);
  });
});
