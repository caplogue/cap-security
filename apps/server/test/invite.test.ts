// SIGNUP=invite and the admin invite API, against a real Worker (wrangler dev, local D1).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { CapClient, DEFAULT_KDF, newId, newVaultKey, toB64url, wrap } from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();

const inviteUrl = inject("inviteUrl");
const openUrl = inject("baseUrl");
const adminToken = inject("adminToken");

const req = (base: string, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
  fetch(base + path, {
    method,
    headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const admin = (method: string, path: string, body?: unknown, token = adminToken) =>
  req(inviteUrl, method, path, body, { authorization: `Bearer ${token}` });

async function createInvite(body: Record<string, unknown> = {}): Promise<{ id: string; code: string; expires_at: number | null }> {
  const r = await admin("POST", "/api/admin/invites", body);
  expect(r.status).toBe(201);
  return r.json();
}

/** A well-formed registration body. Key material is random: these tests never log in with it. */
async function regBody(email: string, invite?: unknown) {
  return {
    account_id: newId(),
    email,
    salt: toB64url(crypto.getRandomValues(new Uint8Array(16))),
    kdf: DEFAULT_KDF,
    ak: toB64url(crypto.getRandomValues(new Uint8Array(32))),
    wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    ...(invite === undefined ? {} : { invite }),
  };
}

const register = async (email: string, invite?: unknown) => (await req(inviteUrl, "POST", "/api/register", await regBody(email, invite))).status;
function sql(query: string): void {
  execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("invitePersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
}

const uniq = (tag: string) => `${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;

describe("admin API auth", () => {
  it("is off (404) when ADMIN_TOKEN is not set", async () => {
    expect((await req(openUrl, "GET", "/api/admin/invites", undefined, { authorization: `Bearer ${adminToken}` })).status).toBe(404);
  });

  it("rejects a missing or wrong token", async () => {
    expect((await req(inviteUrl, "GET", "/api/admin/invites")).status).toBe(401);
    expect((await admin("GET", "/api/admin/invites", undefined, adminToken + "x")).status).toBe(401);
    expect((await admin("POST", "/api/admin/invites", {}, "A".repeat(adminToken.length))).status).toBe(401);
  });

  it("validates the create body", async () => {
    expect((await admin("POST", "/api/admin/invites", { ttl_seconds: 0 })).status).toBe(400);
    expect((await admin("POST", "/api/admin/invites", { ttl_seconds: 1.5 })).status).toBe(400);
    expect((await admin("POST", "/api/admin/invites", { note: 42 })).status).toBe(400);
    // ASVS V6.4.1: at most 30 days
    expect((await admin("POST", "/api/admin/invites", { ttl_seconds: 30 * 24 * 3600 + 1 })).status).toBe(400);
    expect((await admin("POST", "/api/admin/invites", { ttl_seconds: 30 * 24 * 3600 })).status).toBe(201);
  });
});

describe("SIGNUP=invite", () => {
  it("returns the code once and never lists it", async () => {
    const before = Date.now();
    const inv = await createInvite({ note: "for testing" });
    expect(inv.code).toMatch(/^[A-Za-z0-9_-]{43}$/); // 256 bits
    // ASVS V6.4.1: no ttl_seconds → expires 7 days after creation
    const week = 7 * 24 * 3600 * 1000;
    expect(inv.expires_at).toBeGreaterThanOrEqual(before + week);
    expect(inv.expires_at).toBeLessThanOrEqual(Date.now() + week);
    const text = await (await admin("GET", "/api/admin/invites")).text();
    expect(text).not.toContain(inv.code);
    expect(text).not.toContain("code_hash");
    const row = (JSON.parse(text).invites as Record<string, unknown>[]).find((x) => x.id === inv.id);
    expect(row).toMatchObject({ id: inv.id, note: "for testing", status: "unused", used_at: null, used_by: null });
    expect(Object.keys(row!).sort()).toEqual(["created_at", "expires_at", "id", "note", "status", "used_at", "used_by"]);
  });

  it("no code → 403", async () => {
    expect(await register(uniq("nocode"))).toBe(403);
  });

  it("bad code → 403 (unknown, malformed, wrong type)", async () => {
    expect(await register(uniq("bad"), toB64url(crypto.getRandomValues(new Uint8Array(32))))).toBe(403);
    expect(await register(uniq("bad"), "not-a-code")).toBe(403);
    expect(await register(uniq("bad"), 12345)).toBe(403);
  });

  it("valid → 201, used code → 403 the second time", async () => {
    const { id, code } = await createInvite();
    const body = await regBody(uniq("first"), code);
    expect((await req(inviteUrl, "POST", "/api/register", body)).status).toBe(201);
    expect(await register(uniq("second"), code)).toBe(403);
    const row = ((await (await admin("GET", "/api/admin/invites")).json()).invites as Record<string, unknown>[]).find((x) => x.id === id);
    expect(row).toMatchObject({ status: "used", used_by: body.account_id });
  });

  it("expired → 403", async () => {
    const { id, code, expires_at } = await createInvite({ ttl_seconds: 1 });
    expect(typeof expires_at).toBe("number");
    await new Promise((r) => setTimeout(r, 1500));
    expect(await register(uniq("late"), code)).toBe(403);
    const row = ((await (await admin("GET", "/api/admin/invites")).json()).invites as Record<string, unknown>[]).find((x) => x.id === id);
    expect(row).toMatchObject({ status: "expired", used_at: null });
  });

  it("a code stored without an expiry (older versions) lapses 30 days after it was made", async () => {
    const day = 24 * 3600 * 1000;
    const stale = await createInvite();
    const recent = await createInvite();
    sql(`UPDATE invite SET expires_at = NULL, created_at = ${Date.now() - 31 * day} WHERE id = '${stale.id}'`);
    sql(`UPDATE invite SET expires_at = NULL, created_at = ${Date.now() - 29 * day} WHERE id = '${recent.id}'`);
    const rows = (await (await admin("GET", "/api/admin/invites")).json()).invites as Record<string, unknown>[];
    expect(rows.find((x) => x.id === stale.id)).toMatchObject({ status: "expired" });
    expect(rows.find((x) => x.id === recent.id)).toMatchObject({ status: "unused" });
    expect(await register(uniq("stale"), stale.code)).toBe(403);
    expect(await register(uniq("recent"), recent.code)).toBe(201);
  });

  it("a duplicate email does not burn the code (atomic)", async () => {
    const taken = uniq("taken");
    expect(await register(taken, (await createInvite()).code)).toBe(201);
    const { code } = await createInvite();
    expect(await register(taken, code)).toBe(409);
    expect(await register(uniq("fresh"), code)).toBe(201); // still unused after the failed attempt
  });

  it("concurrent use of one code creates exactly one account", async () => {
    const { code } = await createInvite();
    const codes = await Promise.all(Array.from({ length: 5 }, (_, i) => register(uniq(`race${i}`), code)));
    expect(codes.filter((s) => s === 201)).toHaveLength(1);
    expect(codes.filter((s) => s === 403)).toHaveLength(4);
  });

  it("a revoked code → 403", async () => {
    const { id, code } = await createInvite();
    expect((await admin("DELETE", `/api/admin/invites/${id}`)).status).toBe(200);
    expect((await admin("DELETE", `/api/admin/invites/${id}`)).status).toBe(404);
    expect(await register(uniq("revoked"), code)).toBe(403);
  });

  it("works end to end with the client library", async () => {
    const { code } = await createInvite();
    const email = uniq("client");
    const pw = "an invited master password, long enough";
    await new CapClient(inviteUrl).register(email, pw, DEFAULT_KDF, code);
    const c = new CapClient(inviteUrl);
    await c.login(email, pw);
    expect(c.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
