// #5699: GET /api/second-factor tells the vault about passkeys (for the nudge), and the operator reads the
// monthly share of people with a second step or a passkey (GET /api/admin/mfa): totals only.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, DEFAULT_KDF } from "@cap/core";

const baseUrl = inject("baseUrl");
const inviteUrl = inject("inviteUrl");
const adminToken = inject("adminToken");
spreadIps();
const pw = "mfa share test master password, long enough";
type Share = { months: { month: string; people: number; with_second_step: number; percent: number }[]; now: Record<string, number> };

describe("the second step at a glance counts passkeys", () => {
  it("a new account has none of anything", async () => {
    const c = new CapClient(baseUrl);
    const email = `mfa-new-${Date.now()}@example.test`;
    await c.register(email, pw);
    await c.login(email, pw);
    expect(await c.secondFactors()).toMatchObject({ security_keys: 0, totp: false, passkeys: 0 });
  });
});

describe("the operator's monthly share (GET /api/admin/mfa)", () => {
  const admin = (token: string | null = adminToken) =>
    fetch(`${inviteUrl}/api/admin/mfa`, { headers: token === null ? {} : { authorization: `Bearer ${token}` } });

  it("checks the token; off where no admin token is set", async () => {
    expect((await admin(null)).status).toBe(401);
    expect((await admin(adminToken + "x")).status).toBe(401);
    expect((await fetch(`${baseUrl}/api/admin/mfa`, { headers: { authorization: `Bearer ${adminToken}` } })).status).toBe(404);
  });

  it("counts a new person in this month, with no account or email in the answer", async () => {
    const before = (await (await admin()).json()) as Share;
    const inv = await fetch(`${inviteUrl}/api/admin/invites`, { method: "POST", headers: { authorization: `Bearer ${adminToken}` } });
    const { code } = (await inv.json()) as { code: string };
    const email = `mfa-admin-${Date.now()}@example.test`;
    const c = new CapClient(inviteUrl);
    await c.register(email, pw, DEFAULT_KDF, code);
    await c.login(email, pw);
    const res = await admin();
    expect(res.status).toBe(200);
    const text = await res.text();
    const after = JSON.parse(text) as Share;
    expect(after.months).toHaveLength(12);
    expect(after.now.people).toBe(before.now.people + 1);
    expect(after.now.with_second_step).toBe(before.now.with_second_step);
    expect(after.months[11]!.people).toBe(after.now.people);
    expect(text).not.toContain(email);
    expect(text).not.toContain("@");
  });
});
