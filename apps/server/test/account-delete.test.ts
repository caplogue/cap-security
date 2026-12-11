// Deleting an account (POST /api/account/delete): master password and email
// again; afterwards nothing of the account is left (items, attachments, aliases,
// passkeys, sessions, tokens, emergency access, memberships, own audit rows),
// shared vaults that other people still use keep working, and a vault whose
// only owner is leaving (while others are members) blocks the deletion.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { ApiError, CapClient, newId, utf8, memoryDeviceKeys, newDeviceKey } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();
const env = { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" };

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

function r2Has(id: string): boolean {
  try {
    execFileSync(process.execPath, [inject("wrangler"), "r2", "object", "get", `cap-security-files/a/${id}`, "--local", "--persist-to", inject("persist"), "--pipe"], {
      cwd: inject("serverDir"),
      env,
      stdio: "pipe",
    });
    return true;
  } catch {
    return false;
  }
}

const pw = "account delete test master password, long enough";
const status = (p: Promise<unknown>) => p.then(() => 200, (e) => (e instanceof ApiError ? e.status : 0));

async function account(tag: string) {
  const email = `del-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

/** Rows anywhere that still name the account. */
function leftovers(id: string): Record<string, number> {
  // one query for all the tables: every sql() starts wrangler, which can take half a minute on a busy machine
  const q = (t: string, col = "account_id") => `(SELECT COUNT(*) FROM ${t} WHERE ${col} = '${id}')`;
  const parts: Record<string, string> = {
    account: q("account", "id"),
    vault: q("vault", "id"),
    item_personal: q("item", "vault_id"),
    vault_member: q("vault_member"),
    session: q("session"),
    passkey: q("passkey"),
    alias: q("alias"),
    mcp_token: q("mcp_token"),
    audit: q("audit"),
    webauthn_challenge: q("webauthn_challenge"),
    emergency_grantor: q("emergency_access", "grantor_id"),
    emergency_grantee: q("emergency_access", "grantee_id"),
    invite_used_by: q("invite", "used_by"),
  };
  const row = sql<Record<string, number>>(`SELECT ${Object.entries(parts).map(([k, s]) => `${s} AS ${k}`).join(", ")}`)[0]!;
  return Object.fromEntries(Object.entries(row).filter(([, n]) => n > 0));
}

// the checks read the local D1 and R2 through the wrangler CLI (a new process each, slow on Windows)
describe("account deletion", { timeout: 900_000 }, () => {
  it("needs the master password and the email; then removes everything of the account and keeps other people's shared vault", async () => {
    const a = await account("me");
    const b = await account("friend");

    // personal items with a file, an alias, an MCP token, a passkey row, emergency access both ways
    const item = newId();
    const ref = await a.c.uploadAttachment(item, utf8("scan"), "scan.txt", "text/plain");
    await a.c.putItem(item, 0, { title: "Bank", password: "x", attachments: [ref] });
    await a.c.setAliasDestination("me@example.org");
    const alias = await a.c.createAlias("https://shop.example");
    await a.c.createMcpToken("agent", a.email, pw);
    sql(`INSERT INTO passkey (credential_id, account_id, public_key, prf_salt, wrapped_vk, created_at) VALUES ('del-${a.c.accountId}', '${a.c.accountId}', 'pk', 'salt', 'wvk', 0)`);
    await a.c.addTrustedContact(await b.c.myContactCode(), "view", 1);
    await b.c.addTrustedContact(await a.c.myContactCode(), "view", 1);

    // a shared vault only a uses (goes away), and b's shared vault a belongs to (stays)
    const mine = await a.c.createSharedVault();
    const mineItem = newId();
    const mineRef = await a.c.uploadAttachment(mineItem, utf8("solo"), "solo.txt", "text/plain", mine);
    await a.c.putItem(mineItem, 0, { title: "solo", attachments: [mineRef] }, mine);
    const team = await b.c.createSharedVault();
    await b.c.addVaultMember(team, await a.c.myContactCode(), "write");
    await a.c.reloadVaults();
    await a.c.putItem(newId(), 0, { title: "written by a" }, team);
    const teamRef = await a.c.uploadAttachment(newId(), utf8("team file"), "t.txt", "text/plain", team);
    expect(r2Has(ref.id) && r2Has(mineRef.id) && r2Has(teamRef.id)).toBe(true);
    const token = a.c.token!;

    // wrong master password, wrong email
    expect(await status(a.c.deleteAccount(a.email, "not the password at all, long enough", a.email))).toBe(403);
    expect(await status(a.c.deleteAccount(a.email, pw, b.email))).toBe(400);
    expect(leftovers(a.c.accountId!).account).toBe(1);

    const id = a.c.accountId!;
    expect(await a.c.deleteAccount(a.email, pw, a.email.toUpperCase())).toEqual({ vaults: 2, files: 2 });
    expect(a.c.token).toBeNull();

    expect(leftovers(id)).toEqual({});
    expect(sql(`SELECT id FROM vault WHERE id = '${mine}'`)).toEqual([]);
    expect(sql(`SELECT id FROM item WHERE vault_id = '${mine}'`)).toEqual([]);
    expect(sql(`SELECT id FROM alias WHERE id = '${alias.id}'`)).toEqual([]);
    // the address is retired (only its hash is kept) and nobody can take it again (2026-12-05)
    const hash = createHash("sha256").update(alias.address.trim().toLowerCase()).digest("hex");
    expect(sql(`SELECT COUNT(*) AS n FROM alias_retired WHERE hash = '${hash}'`)).toEqual([{ n: 1 }]);
    await b.c.setAliasDestination("friend@example.org");
    const retake = await fetch(`${baseUrl}/api/aliases`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${b.c.token}` },
      body: JSON.stringify({ local: alias.address.split("@")[0] }),
    });
    expect(retake.status).toBe(409);
    expect(sql(`SELECT COUNT(*) AS n FROM attachment WHERE vault_id IN ('${id}', '${mine}')`)).toEqual([{ n: 0 }]);
    expect(r2Has(ref.id)).toBe(false);
    expect(r2Has(mineRef.id)).toBe(false);
    // one anonymous line says an account was deleted
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM audit WHERE kind = 'account_delete' AND account_id IS NULL AND ip IS NULL`)[0]!.n).toBeGreaterThan(0);

    // the old session and the password are dead
    expect((await fetch(`${baseUrl}/api/account`, { headers: { authorization: `Bearer ${token}` } })).status).toBe(401);
    // a deleted account gets the fake prelogin answer, which may ask for a device key (v0.22):
    // give it one, so the sign-in reaches the server either way
    const gone = new CapClient(baseUrl);
    gone.deviceKeys = memoryDeviceKeys({ [a.email]: newDeviceKey() });
    expect(await status(gone.login(a.email, pw))).toBe(401);

    // b's shared vault still works, with a's item and file in it
    await b.c.reloadVaults();
    const titles = (await b.c.sync()).items.filter((i) => i.vault_id === team && !i.deleted).map((i) => i.body?.title);
    expect(titles).toEqual(["written by a"]);
    expect((await b.c.vaultMembers(team)).map((m) => m.email)).toEqual([b.email]);
    expect(r2Has(teamRef.id)).toBe(true);
    const ea = await b.c.emergencyAccess();
    expect(ea.trusted.length + ea.trustedBy.length).toBe(0);

    // the email can be registered again from scratch
    const again = new CapClient(baseUrl);
    await again.register(a.email, pw);
    await again.login(a.email, pw);
    expect((await again.sync()).items).toEqual([]);
  });

  it("the only owner of a shared vault with other members cannot delete the account until someone else is an owner", async () => {
    const a = await account("owner");
    const b = await account("member");
    const vault = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "team wifi" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(), "read");

    const err = await a.c.deleteAccount(a.email, pw, a.email).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(409);
    expect(err.body).toMatchObject({ shared_vaults: [vault], domains: [] });
    expect(leftovers(a.c.accountId!).account).toBe(1);

    await a.c.setVaultMemberRole(vault, b.c.accountId!, "owner");
    await a.c.deleteAccount(a.email, pw, a.email);
    await b.c.reloadVaults();
    expect((await b.c.sync()).items.filter((i) => i.vault_id === vault && !i.deleted).map((i) => i.body?.title)).toEqual(["team wifi"]);
  });
});
