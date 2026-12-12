// #1763 (PQ_SHARING.md §2.3, §4 task 8): v2 contact codes ("c2.<id>.<hash of the X-Wing key>") end to end.
// The device fetches the X-Wing key with ?key_hash= and refuses it unless it hashes to the code
// (scene A); a vault key / VK is then sealed with X-Wing to that key and the roster pins it as pk2.
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, ContactKeyMismatch, keyFingerprint, fromB64url, parseAnyContactCode } from "@cap/core";

const baseUrl = inject("baseUrl");
spreadIps();

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const pw = "contact v2 test master password, long enough";

async function account(tag: string) {
  const email = `c2-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

/** A client whose server answers /api/contacts with another X-Wing key (a server swapping keys). */
function lyingFetch(fake: string, real: typeof fetch): typeof fetch {
  return async (input, init) => {
    const res = await real(input, init);
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!/\/api\/contacts\//.test(url) || !res.ok) return res;
    const body = (await res.json()) as Record<string, unknown>;
    body.public_key_v2 = fake;
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  };
}

describe("v2 contact codes (#1763)", () => {
  it("the code and fingerprint are v2; adding a member seals with X-Wing and pins pk2", async () => {
    const a = await account("own");
    const b = await account("mem");
    const code = await b.c.myContactCode();
    expect(code).toMatch(/^c2\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{43}$/);
    expect(await b.c.myContactCode(1)).toMatch(/^[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{43}$/);

    const p = await a.c.previewContact(code);
    expect(p).toMatchObject({ accountId: b.c.accountId, email: b.email, version: 2 });
    expect(p.fingerprint).toBe(await b.c.myFingerprint());
    expect(p.publicKeyV2).toBe(sql<{ public_key_v2: string }>(`SELECT public_key_v2 FROM account WHERE id = '${b.c.accountId}'`)[0]!.public_key_v2);
    // a v1 code still works, with the v1 fingerprint and version 1 (the screen says "old key")
    const p1 = await a.c.previewContact(await b.c.myContactCode(1));
    expect(p1.version).toBe(1);
    expect(p1.fingerprint).toBe(await keyFingerprint(fromB64url(p1.publicKey)));

    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, code, "write", { how: "code+voice" });
    const seal = sql<{ wrapped_vault_key: string }>(`SELECT wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${b.c.accountId}'`)[0]!;
    expect(seal.wrapped_vault_key.startsWith("x2.")).toBe(true);
    await b.c.reloadVaults();
    expect(b.c.vaults().some((v) => v.id === vault)).toBe(true);

    const ms = await a.c.vaultMembers(vault);
    const mb = ms.find((m) => m.account_id === b.c.accountId)!;
    expect(mb).toMatchObject({ check: "checked", fingerprint_version: 2, fingerprint: p.fingerprint, public_key_v2: p.publicKeyV2 });
    // the member's own device sees itself with its own key
    expect((await b.c.vaultMembers(vault)).find((m) => m.account_id === b.c.accountId)!.check).toBe("self");

    // the server swaps the member's X-Wing key: every device shows it as changed; a v1 swap alone is not what was pinned
    const real = p.publicKeyV2!;
    const fake = randomBytes(1216).toString("base64url");
    sql(`UPDATE account SET public_key_v2 = '${fake}' WHERE id = '${b.c.accountId}'`);
    try {
      expect((await a.c.vaultMembers(vault)).find((m) => m.account_id === b.c.accountId)!.check).toBe("changed");
      expect((await b.c.vaultMembers(vault)).find((m) => m.account_id === b.c.accountId)!.check).toBe("changed");
    } finally {
      sql(`UPDATE account SET public_key_v2 = '${real}' WHERE id = '${b.c.accountId}'`);
    }
    expect((await a.c.vaultMembers(vault)).find((m) => m.account_id === b.c.accountId)!.check).toBe("checked");
  });

  it("a key the server swaps for a v2 code is refused before anything is sealed", async () => {
    const a = await account("own2");
    const b = await account("mem2");
    const code = await b.c.myContactCode();
    const vault = await a.c.createSharedVault();
    const fake = randomBytes(1216).toString("base64url");
    // same session, a fetch that rewrites the contact answer
    const posts: string[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if ((init?.method ?? "GET") !== "GET") posts.push(url);
      return lyingFetch(fake, real)(input, init);
    }) as typeof fetch;
    try {
      await expect(a.c.previewContact(code)).rejects.toBeInstanceOf(ContactKeyMismatch);
      await expect(a.c.addVaultMember(vault, code, "read")).rejects.toBeInstanceOf(ContactKeyMismatch);
      await expect(a.c.addTrustedContact(code, "view", 3)).rejects.toBeInstanceOf(ContactKeyMismatch);
    } finally {
      globalThis.fetch = real;
    }
    expect(posts.filter((u) => /\/api\/vaults\/[^/]+\/members|\/api\/emergency$/.test(new URL(u).pathname))).toEqual([]);
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM vault_member WHERE vault_id = '${vault}'`)[0]!.n).toBe(1);
    // a code whose hash names no key of that account: the server answers 404
    const { accountId } = parseAnyContactCode(code) as { accountId: string };
    await expect(a.c.previewContact(`c2.${accountId}.${randomBytes(32).toString("base64url")}`)).rejects.toMatchObject({ status: 404 });
  });

  it("naming a trusted contact by a v2 code seals the VK with X-Wing, without a v1 pin, and the contact opens it", async () => {
    const a = await account("grantor");
    const g = await account("grantee");
    const id = await a.c.addTrustedContact(await g.c.myContactCode(), "view", 1);
    const row = sql<{ wrapped_vk: string; grantee_pin: string | null }>(`SELECT wrapped_vk, grantee_pin FROM emergency_access WHERE id = '${id}'`)[0]!;
    expect(row.wrapped_vk.startsWith("x2.")).toBe(true);
    expect(row.grantee_pin).toBeNull();
    expect((await a.c.emergencyAccess()).trusted.find((e) => e.id === id)!.seal).toBe(2);
    await g.c.requestEmergency(id);
    await a.c.approveEmergency(id);
    expect(typeof (await g.c.openEmergencyVault(id))).toBe("string");
  });

  it("a member added by an old code upgrades itself; the owner's screen offers to re-protect and the seal becomes v2 (#1811)", async () => {
    const a = await account("own3");
    const b = await account("mem3");
    const vault = await a.c.createSharedVault();
    expect(await a.c.vaultUpgradePending(vault)).toBe(false);
    await a.c.putItem("c2-item-" + Date.now().toString(36).padStart(10, "0"), 0, { title: "door" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write", { how: "code+voice" });
    expect(await a.c.vaultUpgradePending(vault)).toBe(false);
    await b.c.reloadVaults();
    expect(await b.c.upgradeMyRosterKeys()).toEqual([vault]);
    expect(await a.c.vaultUpgradePending(vault)).toBe(true);
    expect(await a.c.upgradeVault(vault)).toBe(true);
    const seal = sql<{ wrapped_vault_key: string }>(`SELECT wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${b.c.accountId}'`)[0]!;
    expect(seal.wrapped_vault_key.startsWith("x2.")).toBe(true);
    expect(await a.c.vaultUpgradePending(vault)).toBe(false);
  });
});
