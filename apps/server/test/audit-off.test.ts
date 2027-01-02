// #5728 (EU CRA Annex I (2)(l)): a person turns the audit log of their own account off and back on. Off, the
// sign-ins and reads of that account are no longer written; failures, refusals and the switch itself still are
// (docs/LOGGING.md "When a person turns the audit log off", src/http.ts AUDIT_ALWAYS). Other accounts are untouched.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CapClient } from "@cap/core";
import { auditAlways } from "../src/http.ts";
import { inProcess, ORIGIN } from "./sqlite-d1.ts";

const pw = "audit off test master password, long enough";
const w = inProcess();
const { store, device } = w;
beforeAll(() => w.install());
afterAll(() => w.restore());

const kinds = (id: string) => store.rows<{ kind: string }>("SELECT kind FROM audit WHERE account_id = ? ORDER BY id", id).map((r) => r.kind);
const idOf = (email: string) => store.rows<{ id: string }>("SELECT id FROM account WHERE email = ?", email)[0]!.id;
const clear = (id: string) => store.rows("DELETE FROM audit WHERE account_id = ?", id);
async function login(email: string, password = pw) {
  const c = new CapClient(ORIGIN);
  await c.login(email, password);
  return c;
}

describe("the person's own audit log (#5728)", () => {
  const email = `audit-off-${Date.now()}@example.test`;
  const other = `audit-other-${Date.now()}@example.test`;

  it("keeps the minimum: failures, refusals, payments, recovery, sharing, the switch; not sign-ins or reads", () => {
    for (const k of ["login_fail", "login_passkey_fail", "audit_off", "audit_on", "audit_off_fail", "rate_limited", "auth_rejected", "input_rejected", "access_denied", "billing_checkout", "recovery_reset", "vault_member_add", "emergency_request", "admin_auth_fail", "account_delete", "register"])
      expect(auditAlways(k), k).toBe(true);
    for (const k of ["login", "logout", "data_read", "item_put", "item_delete", "passkey_add", "session_revoke", "login_second_step", "mcp_auth", "attachment_put"]) expect(auditAlways(k), k).toBe(false);
  });

  it("is on by default; off asks the master password, stops the account's sign-ins being written, keeps failures; on again writes them", async () => {
    device.ip = "10.92.0.1";
    await new CapClient(ORIGIN).register(email, pw);
    await new CapClient(ORIGIN).register(other, pw);
    const c = await login(email);
    const id = idOf(email);
    const otherId = idOf(other);
    expect(await c.auditLogOn()).toBe(true);
    clear(id);
    await login(email);
    expect(kinds(id)).toContain("login");

    // a wrong master password changes nothing
    await expect(c.setAuditLog(email, "not the password at all, but long", false)).rejects.toMatchObject({ status: 403 });
    expect(await c.auditLogOn()).toBe(true);
    expect(kinds(id)).toContain("audit_off_fail");

    expect(await c.setAuditLog(email, pw, false)).toBe(false);
    expect(await c.auditLogOn()).toBe(false);
    expect(store.rows<{ audit_off: number }>("SELECT audit_off FROM account WHERE id = ?", id)[0]!.audit_off).toBe(1);
    expect(kinds(id)).toContain("audit_off");

    clear(id);
    clear(otherId);
    await login(email);
    await expect(login(email, "a wrong password that is long enough")).rejects.toBeTruthy();
    // off: no sign-in row; the failure still is
    expect(kinds(id)).toEqual(["login_fail"]);
    // another account is not touched
    await login(other);
    expect(kinds(otherId)).toContain("login");

    // back on
    expect(await c.setAuditLog(email, pw, true)).toBe(true);
    expect(kinds(id)).toContain("audit_on");
    clear(id);
    await login(email);
    expect(kinds(id)).toContain("login");
  });

  it("answers only a signed-in account", async () => {
    expect((await fetch(`${ORIGIN}/api/account/audit-log`)).status).toBe(401);
    expect((await fetch(`${ORIGIN}/api/account/audit-log`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ on: false }) })).status).toBe(401);
  });
});
