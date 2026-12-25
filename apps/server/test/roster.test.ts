// Audit T-60 (docs/PQ_SHARING.md §3): each shared vault keeps the keys an owner checked in a
// roster item under the vault key. The member list compares the key the server lists now with
// that pin: ✔ checked / ⚠ changed since it was checked / not checked.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, MemberKeyChanged, PinNotSaved, ROSTER_ID, UncheckedMembers, generateAccountKeyPair, newId, toB64url } from "@cap/core";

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

const pw = "roster test master password, long enough";

async function account(tag: string) {
  const email = `roster-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

const states = async (c: CapClient, vault: string) => Object.fromEntries((await c.vaultMembers(vault)).map((m) => [m.account_id, m.check]));

describe("shared vault roster (T-60)", () => {
  it("adding a member pins the key from the code; the roster is never listed as an item", async () => {
    const a = await account("own");
    const b = await account("mem");
    const vault = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "team wifi" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write", { how: "code+voice" });

    const list = await a.c.vaultMembers(vault);
    const mb = list.find((m) => m.account_id === b.c.accountId)!;
    expect(mb).toMatchObject({ check: "checked", checked_by: a.c.accountId });
    expect(mb.checked_at).toBeGreaterThan(0);
    expect(list.find((m) => m.account_id === a.c.accountId)!.check).toBe("self");

    // the roster is a normal encrypted row: the server sees ciphertext only
    const row = sql<{ body: string }>(`SELECT body FROM item WHERE vault_id = '${vault}' AND id = '${ROSTER_ID}'`);
    expect(row).toHaveLength(1);
    expect(row[0]!.body).not.toContain(b.c.accountId!);

    // the member reads the same pins (the owner pinned its own key, from its private key, too), and neither side lists the roster as an item
    await b.c.reloadVaults();
    expect(await states(b.c, vault)).toEqual({ [a.c.accountId!]: "checked", [b.c.accountId!]: "self" });
    for (const c of [a.c, b.c]) {
      const ids = (await c.sync()).items.filter((i) => i.vault_id === vault).map((i) => i.id);
      expect(ids).toHaveLength(1);
      expect(ids).not.toContain(ROSTER_ID);
    }
  });

  it("a key the server swaps after the check shows as changed, for every member", async () => {
    const a = await account("own2");
    const b = await account("mem2");
    const c = await account("mem3");
    const vault = await a.c.createSharedVault();
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "read");
    await c.c.reloadVaults();
    expect((await states(a.c, vault))[b.c.accountId!]).toBe("checked");
    expect((await states(c.c, vault))[b.c.accountId!]).toBe("checked");

    // the server (or someone with its database) hands out its own key for b
    const swapped = toB64url((await generateAccountKeyPair()).publicKey);
    sql(`UPDATE account SET public_key = '${swapped}' WHERE id = '${b.c.accountId}'`);
    expect((await states(a.c, vault))[b.c.accountId!]).toBe("changed");
    expect((await states(c.c, vault))[b.c.accountId!]).toBe("changed");
    expect((await states(a.c, vault))[c.c.accountId!]).toBe("checked");

    // confirming refuses a key other than the one shown; after comparing the new fingerprint the owner may accept it
    await expect(a.c.confirmVaultMember(vault, b.c.accountId!, await b.c.myContactCode(1).then((x) => x.split(".")[1]!))).rejects.toThrow(/changed while you were comparing/);
    await a.c.confirmVaultMember(vault, b.c.accountId!, swapped);
    expect((await states(a.c, vault))[b.c.accountId!]).toBe("checked");
    // a reader may not confirm
    await expect(c.c.confirmVaultMember(vault, b.c.accountId!, swapped)).rejects.toThrow(/only an owner/);
  });

  it("a member without a pin (a vault from before the roster, or a failed write) is not checked until the owner confirms", async () => {
    const a = await account("own4");
    const b = await account("mem4");
    const vault = await a.c.createSharedVault();
    // the roster write fails right after the key was sealed: the member is in, the pin is not
    const real = (a.c as unknown as { pinMember: unknown }).pinMember;
    (a.c as unknown as { pinMember: () => Promise<void> }).pinMember = async () => {
      throw new Error("network down");
    };
    await expect(a.c.addVaultMember(vault, await b.c.myContactCode(1), "write")).rejects.toBeInstanceOf(PinNotSaved);
    (a.c as unknown as { pinMember: unknown }).pinMember = real;
    expect(sql(`SELECT 1 AS x FROM vault_member WHERE vault_id = '${vault}' AND account_id = '${b.c.accountId}'`)).toHaveLength(1);
    expect((await states(a.c, vault))[b.c.accountId!]).toBe("unchecked");

    // re-confirm flow: the owner compares the fingerprint shown in the list and confirms that key
    const listed = (await a.c.vaultMembers(vault)).find((m) => m.account_id === b.c.accountId)!;
    expect(listed.fingerprint).toBe(await b.c.myFingerprint());
    await a.c.confirmVaultMember(vault, b.c.accountId!, listed.public_key);
    expect((await states(a.c, vault))[b.c.accountId!]).toBe("checked");

    // a fresh device of the owner (new session, empty caches) reads the same pins
    const again = new CapClient(baseUrl);
    await again.login(a.email, pw);
    expect((await states(again, vault))[b.c.accountId!]).toBe("checked");
  });
  it("rotation seals to the pinned keys only: a swapped key stops it before anything is sent (T-60 task 6)", async () => {
    const a = await account("own5");
    const b = await account("mem5");
    const c = await account("mem6");
    const vault = await a.c.createSharedVault();
    await a.c.putItem(newId(), 0, { title: "door" }, vault);
    await a.c.addVaultMember(vault, await b.c.myContactCode(1), "write");
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "read");
    const snapshot = () => [
      sql(`SELECT account_id, wrapped_vault_key FROM vault_member WHERE vault_id = '${vault}' ORDER BY account_id`),
      sql(`SELECT id, revision, wrapped_ik FROM item WHERE vault_id = '${vault}' ORDER BY id`),
      sql(`SELECT key_gen FROM vault WHERE id = '${vault}'`),
    ];
    const realB = sql<{ public_key: string }>(`SELECT public_key FROM account WHERE id = '${b.c.accountId}'`)[0]!.public_key;
    const swapped = toB64url((await generateAccountKeyPair()).publicKey);
    sql(`UPDATE account SET public_key = '${swapped}' WHERE id = '${b.c.accountId}'`);
    const before = snapshot();
    const sent: string[] = [];
    const real = a.c.fetch;
    a.c.fetch = (input, init) => {
      sent.push(`${init?.method ?? "GET"} ${String(input)}`);
      return real(input, init);
    };
    const err = await a.c.removeVaultMember(vault, c.c.accountId!).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(MemberKeyChanged);
    expect((err as MemberKeyChanged).members.map((m) => m.accountId)).toEqual([b.c.accountId]);
    // nothing but reads went out, and the vault is as it was
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.filter((x) => !x.startsWith("GET "))).toEqual([]);
    expect(snapshot()).toEqual(before);
    // even with allowUnchecked a changed key is refused
    await expect(a.c.removeVaultMember(vault, c.c.accountId!, { allowUnchecked: true })).rejects.toBeInstanceOf(MemberKeyChanged);
    a.c.fetch = real;

    // with the real key back the rotation goes through, sealed to b's pinned key: b still opens the vault
    sql(`UPDATE account SET public_key = '${realB}' WHERE id = '${b.c.accountId}'`);
    await a.c.removeVaultMember(vault, c.c.accountId!);
    expect(sql(`SELECT key_gen FROM vault WHERE id = '${vault}'`)).toEqual([{ key_gen: 1 }]);
    await b.c.reloadVaults();
    expect((await b.c.sync()).items.filter((i) => i.vault_id === vault && !i.deleted).map((i) => i.body?.title)).toEqual(["door"]);
    // the removed member's pin is dropped
    expect(Object.keys(await states(a.c, vault)).sort()).toEqual([a.c.accountId!, b.c.accountId!].sort());
  });

  it("a member nobody checked stops the rotation until it is explicitly allowed", async () => {
    const a = await account("own7");
    const b = await account("mem7");
    const c = await account("mem8");
    const vault = await a.c.createSharedVault();
    const real = (a.c as unknown as { pinMember: unknown }).pinMember;
    (a.c as unknown as { pinMember: () => Promise<void> }).pinMember = async () => {
      throw new Error("network down");
    };
    await expect(a.c.addVaultMember(vault, await b.c.myContactCode(1), "write")).rejects.toBeInstanceOf(PinNotSaved);
    (a.c as unknown as { pinMember: unknown }).pinMember = real;
    await a.c.addVaultMember(vault, await c.c.myContactCode(1), "write");
    const keyGen = () => sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${vault}'`)[0]!.key_gen;
    const err = await a.c.removeVaultMember(vault, c.c.accountId!).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(UncheckedMembers);
    expect((err as UncheckedMembers).members.map((m) => m.email)).toEqual([b.email]);
    expect(keyGen()).toBe(0);
    await a.c.removeVaultMember(vault, c.c.accountId!, { allowUnchecked: true });
    expect(keyGen()).toBe(1);
    await b.c.reloadVaults();
    expect(b.c.vaults().some((v) => v.id === vault)).toBe(true);
  });
  it("one client's roster writes of a vault at once go one after another: no 409, every pin kept (#3235)", async () => {
    const a = await account("race-own");
    const ms = await Promise.all(["race-1", "race-2", "race-3"].map(account));
    const vault = await a.c.createSharedVault();
    const codes = await Promise.all(ms.map((m) => m.c.myContactCode(1)));
    // a fresh sign-in, as the page has it after an unlock: its own key goes into the roster while members are added
    const fresh = new CapClient(baseUrl);
    await fresh.login(a.email, pw);
    const real = globalThis.fetch;
    const conflicts: string[] = [];
    globalThis.fetch = async (input, init) => {
      const r = await real(input, init);
      if (r.status === 409 && String(input).includes(ROSTER_ID)) conflicts.push(String(input));
      return r;
    };
    try {
      await Promise.all([fresh.upgradeMyRosterKeys(), ...codes.map((code) => fresh.addVaultMember(vault, code, "read")), fresh.upgradeMyRosterKeys()]);
    } finally {
      globalThis.fetch = real;
    }
    expect(conflicts).toEqual([]);
    expect(await states(a.c, vault)).toEqual({ [a.c.accountId!]: "self", ...Object.fromEntries(ms.map((m) => [m.c.accountId!, "checked"])) });
  });
});
