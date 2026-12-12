// #1761 (audit T-60, docs/PQ_SHARING.md §4 task 4): at unlock the device makes the account's
// X-Wing key pair once and, afterwards, refuses a server whose v2 public key is not the one its
// seed makes. The offline copy carries the wrapped seed; a recovery re-wraps it under the new VK.
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient, type OfflineSnapshot, newVaultKey, toB64url, wrapPrivateKeyV2, xwingKeyPair } from "@cap/core";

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

const pw = "unlock v2 test master password, long enough";
const newPw = "unlock v2 test new master password, long";

/** Counts the uploads of the v2 key pair made through fetch. */
const realFetch = globalThis.fetch;
let puts = 0;
/** when set, recovery resets go out without the re-wrapped seed (as an app from before #1761 sends them) */
let dropSeed = false;
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  if ((init?.method ?? "GET") === "PUT" && url.endsWith("/api/account/keys/v2")) puts++;
  if (dropSeed && url.endsWith("/api/recovery/reset") && typeof init?.body === "string") {
    const { new_wrapped_private_key_v2: _drop, ...rest } = JSON.parse(init.body) as Record<string, unknown>;
    init = { ...init, body: JSON.stringify(rest) };
  }
  return realFetch(input, init);
}) as typeof fetch;
afterEach(() => {
  puts = 0;
  dropSeed = false;
});

const v2Row = (id: string) =>
  sql<{ public_key_v2: string | null; wrapped_private_key_v2: string | null }>(`SELECT public_key_v2, wrapped_private_key_v2 FROM account WHERE id = '${id}'`)[0]!;

async function account(tag: string) {
  const email = `uv2-${tag}-${Date.now()}@example.test`;
  const c = new CapClient(baseUrl);
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

describe("X-Wing key pair at unlock (T-60 task 4)", () => {
  it("a new account gets its v2 pair once; further unlocks use it and send nothing", async () => {
    const { c, email } = await account("new");
    const id = c.accountId!;
    const row = v2Row(id);
    const mine = c.myPublicKeyV2()!;
    expect(mine).toHaveLength(1216);
    expect(row.public_key_v2).toBe(toB64url(mine));
    expect(row.wrapped_private_key_v2).toBeTruthy();
    // register's unlock and login's unlock: one upload in all
    expect(puts).toBe(1);

    const d = new CapClient(baseUrl);
    await d.login(email, pw);
    expect(toB64url(d.myPublicKeyV2()!)).toBe(row.public_key_v2);
    expect(v2Row(id)).toEqual(row);
    expect(puts).toBe(1);

    // a kept session carries the seed
    const kept = d.exportSession()!;
    expect(typeof kept.sk2).toBe("string");
    const e = new CapClient(baseUrl);
    expect(e.restoreSession(kept)).toBe(true);
    expect(toB64url(e.myPublicKeyV2()!)).toBe(row.public_key_v2);
    d.lock();
    expect(() => d.myPublicKeyV2()).toThrow();
  });

  it("an existing account without a v2 pair gets one at its next unlock", async () => {
    const { c, email } = await account("old");
    const id = c.accountId!;
    sql(`UPDATE account SET public_key_v2 = NULL, wrapped_private_key_v2 = NULL WHERE id = '${id}'`);
    puts = 0;
    const d = new CapClient(baseUrl);
    await d.login(email, pw);
    expect(puts).toBe(1);
    const row = v2Row(id);
    expect(row.public_key_v2).toBe(toB64url(d.myPublicKeyV2()!));
    // the v1 pair is untouched and still opens the account's shared vaults
    const vault = await d.createSharedVault();
    await d.reloadVaults();
    expect(d.vaults().some((v) => v.id === vault)).toBe(true);
  });

  it("refuses to unlock when the server's v2 public key or wrapped seed is not this account's", async () => {
    const { c, email } = await account("swap");
    const id = c.accountId!;
    const good = v2Row(id);
    const other = xwingKeyPair();

    // the server lists another public key next to the account's own wrapped seed
    sql(`UPDATE account SET public_key_v2 = '${toB64url(other.publicKey)}' WHERE id = '${id}'`);
    await expect(new CapClient(baseUrl).login(email, pw)).rejects.toThrow(/post-quantum public key/);

    // the server swaps in a key pair of its own (seed wrapped under a key it chose): the VK does not open it
    const forged = await wrapPrivateKeyV2(newVaultKey(), other.seed, id);
    sql(`UPDATE account SET public_key_v2 = '${toB64url(other.publicKey)}', wrapped_private_key_v2 = '${forged}' WHERE id = '${id}'`);
    await expect(new CapClient(baseUrl).login(email, pw)).rejects.toThrow();

    // only half of a pair on file
    sql(`UPDATE account SET public_key_v2 = NULL, wrapped_private_key_v2 = '${good.wrapped_private_key_v2}' WHERE id = '${id}'`);
    await expect(new CapClient(baseUrl).login(email, pw)).rejects.toThrow(/half/);

    // back to the real pair: unlocks again, nothing new uploaded
    sql(`UPDATE account SET public_key_v2 = '${good.public_key_v2}', wrapped_private_key_v2 = '${good.wrapped_private_key_v2}' WHERE id = '${id}'`);
    puts = 0;
    const ok = new CapClient(baseUrl);
    await ok.login(email, pw);
    expect(toB64url(ok.myPublicKeyV2()!)).toBe(good.public_key_v2);
    expect(puts).toBe(0);
  });

  it("the offline copy carries the wrapped seed and opens with it; a changed v2 key in the copy is refused", async () => {
    const { c, email } = await account("off");
    await c.sync({});
    const snap = await c.offlineSnapshot(email);
    const row = v2Row(c.accountId!);
    expect(snap.public_key_v2).toBe(row.public_key_v2);
    expect(snap.wrapped_private_key_v2).toBe(row.wrapped_private_key_v2);
    const stored = JSON.parse(JSON.stringify(snap)) as OfflineSnapshot;

    const off = new CapClient(baseUrl);
    await off.unlockOffline(stored, pw);
    expect(toB64url(off.myPublicKeyV2()!)).toBe(row.public_key_v2);

    const bad = { ...stored, public_key_v2: toB64url(xwingKeyPair().publicKey) };
    await expect(new CapClient(baseUrl).unlockOffline(bad, pw)).rejects.toThrow(/post-quantum/);

    // a copy from before #1761 (no v2 fields) still opens, without a v2 key
    const { public_key_v2: _p, wrapped_private_key_v2: _w, ...old } = stored;
    const o = new CapClient(baseUrl);
    await o.unlockOffline(old as OfflineSnapshot, pw);
    expect(o.myPublicKeyV2()).toBeNull();

    // the server's copy differs from the seed in memory: no offline copy is made
    sql(`UPDATE account SET public_key_v2 = '${toB64url(xwingKeyPair().publicKey)}' WHERE id = '${c.accountId}'`);
    await expect(c.offlineSnapshot(email)).rejects.toThrow(/post-quantum/);
    sql(`UPDATE account SET public_key_v2 = '${row.public_key_v2}' WHERE id = '${c.accountId}'`);
  });

  it("a recovery re-wraps the seed under the new VK: the same v2 key unlocks afterwards", async () => {
    const { c, email, recoveryCode } = await account("rec");
    const id = c.accountId!;
    const before = v2Row(id);
    c.lock();
    puts = 0;
    const r = new CapClient(baseUrl);
    const { unlocked } = await r.recover(email, recoveryCode, newPw);
    expect(unlocked).toBe(true);
    const after = v2Row(id);
    expect(after.public_key_v2).toBe(before.public_key_v2);
    expect(after.wrapped_private_key_v2).not.toBe(before.wrapped_private_key_v2);
    expect(toB64url(r.myPublicKeyV2()!)).toBe(before.public_key_v2);
    expect(puts).toBe(0);
    const d = new CapClient(baseUrl);
    await d.login(email, newPw);
    expect(toB64url(d.myPublicKeyV2()!)).toBe(before.public_key_v2);
  });

  it("a reset that does not carry the seed is refused with a clear error, and nothing changes", async () => {
    const { c, email, recoveryCode } = await account("oldapp");
    const id = c.accountId!;
    const before = sql<Record<string, unknown>>(`SELECT wrapped_vk, wrapped_private_key, wrapped_private_key_v2 FROM account WHERE id = '${id}'`)[0];
    dropSeed = true;
    await expect(new CapClient(baseUrl).recover(email, recoveryCode, newPw)).rejects.toThrow(/update the app/);
    dropSeed = false;
    expect(sql(`SELECT wrapped_vk, wrapped_private_key, wrapped_private_key_v2 FROM account WHERE id = '${id}'`)[0]).toEqual(before);
    // the old password still opens the account with the same v2 key
    const d = new CapClient(baseUrl);
    await d.login(email, pw);
    expect(toB64url(d.myPublicKeyV2()!)).toBe(v2Row(id).public_key_v2);
  });
});
