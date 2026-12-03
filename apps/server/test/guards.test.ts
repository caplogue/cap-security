// What the server answers to malformed ids and to features that are switched off.
// Pinned so the shared helpers (idParam, feature) keep every endpoint's answer the same.
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient } from "@cap/core";

spreadIps();
const baseUrl = inject("baseUrl");

const pw = "guards test master password, long enough";
async function account(url: string) {
  const c = new CapClient(url);
  const email = `guard-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  await c.login(email, pw);
  return c;
}
const call = async (url: string, token: string, method: string, path: string, headers: Record<string, string> = {}, body?: unknown) => {
  const r = await fetch(url + path, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return [r.status, ((await r.json().catch(() => ({}))) as { error?: string }).error];
};

describe("malformed ids", () => {
  it("every endpoint with an id in the path refuses a malformed one the same way as before", async () => {
    const a = await account(baseUrl);
    const t = a.token!;
    const bad = "bad%21id";
    const good = "AAAAAAAAAAAAAAAAAAAAAA";
    const cases: [string, string, unknown[], Record<string, string>?, unknown?][] = [
      ["GET", `/api/vaults/${bad}/members`, [400, "invalid vault id"]],
      ["POST", `/api/vaults/${bad}/members`, [400, "invalid vault id"], {}, {}],
      ["PATCH", `/api/vaults/${good}/members/${bad}`, [404, "vault not found"], {}, { role: "read" }],
      ["GET", `/api/contacts/${bad}?public_key=x`, [400, "invalid request"]],
      ["POST", `/api/emergency/${bad}/request`, [404, "not found"]],
      ["DELETE", `/api/emergency/${bad}`, [404, "not found"]],
      ["PUT", `/api/items/${bad}`, [400, "invalid item id"], { "if-match": "0" }, { v: 1 }],
      ["DELETE", `/api/items/${bad}`, [400, "invalid item id"], { "if-match": "1" }],
      ["GET", `/api/attachments/${bad}`, [400, "invalid id"]],
      ["DELETE", `/api/attachments/${bad}`, [400, "invalid id"]],
      ["PUT", `/api/attachments/${bad}?item=${good}`, [400, "invalid id"], { "content-length": "40" }],
      ["PUT", `/api/attachments/${good}?item=${bad}`, [400, "invalid id"], { "content-length": "40" }],
    ];
    for (const [m, p, want, h, b] of cases) {
      const got = await call(baseUrl, t, m, p, h, b);
      expect([m, p, ...got]).toEqual([m, p, ...want]);
    }
  });

  it("admin: a malformed invite id", async () => {
    const r = await fetch(`${inject("inviteUrl")}/api/admin/invites/bad%21id`, { method: "DELETE", headers: { authorization: `Bearer ${inject("adminToken")}` } });
    expect(r.status).toBe(400);
    expect((await r.json()).error).toBe("invalid invite id");
  });
});

describe("features that are off", () => {
  it("own domains answer 404 where they are not offered", async () => {
    const a = await account(baseUrl);
    expect(await call(baseUrl, a.token!, "GET", "/api/domains")).toEqual([404, "not found"]);
    expect(await call(baseUrl, a.token!, "POST", "/api/domains", {}, { domain: "x.example" })).toEqual([404, "not found"]);
  });
});
