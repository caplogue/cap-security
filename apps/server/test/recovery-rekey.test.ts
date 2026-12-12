// Audit T-11: a recovery makes a NEW VK for the personal vault. Every live item (trash too) and the
// private key are re-wrapped under it; the old VK opens nothing that is left; a reset that would
// leave an item under the old VK is refused (409) and changes nothing; writes made under the old
// key generation are refused; earlier versions and the old manifest go; trusted contacts are marked.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import {
  CapClient,
  decryptItem,
  deriveRecoveryAuthKey,
  encryptItem,
  fromB64url,
  LABEL,
  newId,
  newVaultKey,
  toB64url,
  unwrap,
  unwrapPrivateKey,
  wrap,
} from "@cap/core";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "recovery rekey test master password, long enough";
const newPw = "recovery rekey test new master password, long";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function account(tag: string) {
  const c = new CapClient(baseUrl);
  const email = `rekey-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  const { recoveryCode } = await c.register(email, pw);
  await c.login(email, pw);
  return { c, email, recoveryCode };
}

const post = async (path: string, body: unknown) => {
  const r = await fetch(baseUrl + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: r.status, body: (await r.json()) as Record<string, any> }; // eslint-disable-line @typescript-eslint/no-explicit-any
};

const rows = (vault: string) =>
  sql<{ id: string; revision: number; wrapped_ik: string; body: string }>(
    `SELECT id, revision, wrapped_ik, body FROM item WHERE vault_id = '${vault}' AND deleted_at IS NULL`,
  );

const opens = async (vk: Uint8Array, r: { id: string; revision: number; wrapped_ik: string; body: string }) => {
  try {
    await decryptItem(vk, r.id, r.revision, r);
    return true;
  } catch {
    return false;
  }
};

/** A reset body as the client would build it, with the items the caller chooses (not sent). */
async function resetBody(email: string, code: string, start: Record<string, any>, items: unknown[]) { // eslint-disable-line @typescript-eslint/no-explicit-any
  return {
    email,
    rak: toB64url(await deriveRecoveryAuthKey(code)),
    new_salt: toB64url(crypto.getRandomValues(new Uint8Array(16))),
    new_kdf: start.kdf,
    new_ak: toB64url(crypto.getRandomValues(new Uint8Array(32))),
    new_wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    new_recovery_wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
    new_recovery_auth: toB64url(crypto.getRandomValues(new Uint8Array(32))),
    key_gen: start.key_gen,
    items,
    new_wrapped_private_key: start.wrapped_private_key ? await wrap(newVaultKey(), newVaultKey(), "test") : null,
    // #1761: the X-Wing seed moves with the VK too
    new_wrapped_private_key_v2: start.wrapped_private_key_v2 ? await wrap(newVaultKey(), newVaultKey(), "test") : null,
  };
}

describe("recovery makes a new VK (audit T-11)", () => {
  it("every item opens with the new VK and none with the old; the private key and the manifest move too", async () => {
    const { c, email, recoveryCode } = await account("a");
    const ids = [newId(), newId(), newId()];
    await c.putItem(ids[0]!, 0, { title: "bank", password: "one" });
    await c.putItem(ids[0]!, 1, { title: "bank", password: "two" }); // leaves a history row
    await c.putItem(ids[1]!, 0, { title: "mail" });
    await c.putItem(ids[2]!, 0, { title: "old" });
    await c.trashItem(ids[2]!, 1, { title: "old" }); // the trash is re-wrapped too
    const shared = await c.createSharedVault();
    const oldVk = fromB64url(c.exportSession()!.vk);
    const before = rows(c.accountId!);
    expect(before).toHaveLength(3);
    for (const r of before) expect(await opens(oldVk, r)).toBe(true);
    expect(sql(`SELECT 1 FROM item_history WHERE vault_id = '${c.accountId}'`)).toHaveLength(1);

    const r = new CapClient(baseUrl);
    const { unlocked } = await r.recover(email, recoveryCode, newPw);
    expect(unlocked).toBe(true);
    const newVk = fromB64url(r.exportSession()!.vk);
    expect(toB64url(newVk)).not.toBe(toB64url(oldVk));

    const after = rows(r.accountId!);
    expect(after.map((x) => [x.id, x.revision]).sort()).toEqual(before.map((x) => [x.id, x.revision]).sort());
    for (const x of after) {
      expect(await opens(newVk, x)).toBe(true);
      expect(await opens(oldVk, x)).toBe(false);
    }
    // the private key: the new VK opens it, the old one does not (shared vaults still open)
    const [acct] = sql<{ wrapped_private_key: string }>(`SELECT wrapped_private_key FROM account WHERE id = '${r.accountId}'`);
    await expect(unwrapPrivateKey(oldVk, acct!.wrapped_private_key, r.accountId!)).rejects.toThrow();
    await unwrapPrivateKey(newVk, acct!.wrapped_private_key, r.accountId!);
    expect(r.vaults().map((v) => v.id)).toContain(shared);
    // the key generation went up; earlier versions (old VK) are gone
    expect(sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${r.accountId}'`)[0]!.key_gen).toBe(1);
    expect(sql(`SELECT 1 FROM item_history WHERE vault_id = '${r.accountId}'`)).toHaveLength(0);

    // a fresh sign-in reads everything (the manifest signed under the new VK checks out) and writes
    const fresh = new CapClient(baseUrl);
    await fresh.login(email, newPw);
    const s = await fresh.sync();
    expect(s.unreadable).toEqual([]);
    expect(s.items.filter((i) => !i.deleted).map((i) => (i.body as { title: string }).title).sort()).toEqual(["bank", "mail"]);
    expect((s.items.find((i) => i.id === ids[0]) as { body: { password: string } }).body.password).toBe("two");
    expect(await fresh.putItem(ids[1]!, 1, { title: "mail 2" })).toBe(2);
    expect(s.items.filter((i) => i.trashed).map((i) => i.id)).toEqual([ids[2]]);
    const [man] = sql<{ key_gen: number }>(`SELECT key_gen FROM vault_manifest WHERE vault_id = '${r.accountId}'`);
    expect(man!.key_gen).toBe(1);

    // a write made under the old key generation (a device that still holds the old VK) is refused
    const enc = await encryptItem(oldVk, newId(), 1, { title: "planted" });
    const planted = await fetch(`${baseUrl}/api/items/${newId()}?key_gen=0`, {
      method: "PUT",
      headers: { "content-type": "application/json", authorization: `Bearer ${fresh.token}`, "if-match": "0" },
      body: JSON.stringify(enc),
    });
    expect(planted.status).toBe(409);
  });

  it("a reset that leaves an item under the old VK is refused (409) and changes nothing", async () => {
    const { c, email, recoveryCode } = await account("b");
    const a = newId();
    const b = newId();
    await c.putItem(a, 0, { title: "a" });
    await c.putItem(b, 0, { title: "b" });
    const rak = toB64url(await deriveRecoveryAuthKey(recoveryCode));
    const start = await post("/api/recovery/start", { email, rak });
    expect(start.status).toBe(200);
    expect(start.body.key_gen).toBe(0);
    expect((start.body.items as { id: string }[]).map((x) => x.id).sort()).toEqual([a, b].sort());
    const oldVk = fromB64url(c.exportSession()!.vk);
    const vk = newVaultKey();
    const one = start.body.items.find((x: { id: string }) => x.id === a);
    const ik = await unwrap(oldVk, one.wrapped_ik, LABEL.ikAad(a));
    const onlyA = [{ id: a, revision: one.revision, wrapped_ik: await wrap(vk, ik, LABEL.ikAad(a)) }];

    // b is left out
    expect((await post("/api/recovery/reset", await resetBody(email, recoveryCode, start.body, onlyA))).status).toBe(409);
    // a stale revision counts as left out
    const stale = [...onlyA, { id: b, revision: 0, wrapped_ik: onlyA[0]!.wrapped_ik }];
    expect((await post("/api/recovery/reset", await resetBody(email, recoveryCode, start.body, stale))).status).toBe(409);
    // the key generation must be the one the device started from
    const bothRow = start.body.items.find((x: { id: string }) => x.id === b);
    const both = [...onlyA, { id: b, revision: bothRow.revision, wrapped_ik: onlyA[0]!.wrapped_ik }];
    expect((await post("/api/recovery/reset", { ...(await resetBody(email, recoveryCode, start.body, both)), key_gen: 7 })).status).toBe(409);
    // the private key must be re-wrapped when there is one
    expect((await post("/api/recovery/reset", { ...(await resetBody(email, recoveryCode, start.body, both)), new_wrapped_private_key: null })).status).toBe(409);
    // a reset without the new-VK fields is not a reset any more
    const { items: _i, key_gen: _k, ...old } = await resetBody(email, recoveryCode, start.body, both);
    expect((await post("/api/recovery/reset", old)).status).toBe(400);

    // nothing changed: the old password and the old VK still work, the recovery code too
    const again = new CapClient(baseUrl);
    await again.login(email, pw);
    expect((await again.sync()).items.map((i) => (i.body as { title: string }).title).sort()).toEqual(["a", "b"]);
    for (const x of rows(c.accountId!)) expect(await opens(oldVk, x)).toBe(true);
    expect(sql<{ key_gen: number }>(`SELECT key_gen FROM vault WHERE id = '${c.accountId}'`)[0]!.key_gen).toBe(0);
    await new CapClient(baseUrl).recover(email, recoveryCode, newPw);
  });

  it("a vault sent in parts (staged) is applied all at once by the reset", async () => {
    const { c, email, recoveryCode } = await account("c");
    const ids = [newId(), newId(), newId()];
    for (const [n, id] of ids.entries()) await c.putItem(id, 0, { title: `item ${n}` });
    const oldVk = fromB64url(c.exportSession()!.vk);
    const rak = toB64url(await deriveRecoveryAuthKey(recoveryCode));
    const start = await post("/api/recovery/start", { email, rak });
    const vk = newVaultKey();
    const re = [];
    for (const it of start.body.items as { id: string; revision: number; wrapped_ik: string }[]) {
      const ik = await unwrap(oldVk, it.wrapped_ik, LABEL.ikAad(it.id));
      re.push({ id: it.id, revision: it.revision, wrapped_ik: await wrap(vk, ik, LABEL.ikAad(it.id)) });
    }
    expect((await post("/api/recovery/stage", { email, rak, key_gen: 0, items: re.slice(0, 2) })).body.staged).toBe(2);
    // staging changes nothing in the vault
    for (const x of rows(c.accountId!)) expect(await opens(oldVk, x)).toBe(true);
    const body = await resetBody(email, recoveryCode, start.body, re.slice(2));
    expect((await post("/api/recovery/reset", body)).status).toBe(200);
    for (const x of rows(c.accountId!)) {
      expect(await opens(vk, x)).toBe(true);
      expect(await opens(oldVk, x)).toBe(false);
    }
    expect(sql(`SELECT 1 FROM recovery_stage WHERE account_id = '${c.accountId}'`)).toHaveLength(0);
    // the stage needs the recovery code
    const wrong = toB64url(crypto.getRandomValues(new Uint8Array(32)));
    expect((await post("/api/recovery/stage", { email, rak: wrong, key_gen: 1, items: re.slice(0, 1) })).status).toBe(401);
  });

  it("trusted contacts are marked: the old sealed VK is no longer handed out", async () => {
    const grantor = await account("grantor");
    const grantee = await account("grantee");
    const id = await grantor.c.addTrustedContact(await grantee.c.myContactCode(), "view", 3);
    await grantee.c.requestEmergency(id);
    await grantor.c.approveEmergency(id);
    const opened = await grantee.c.openEmergencyVault(id);
    expect(opened).toBe(grantor.c.accountId);

    await new CapClient(baseUrl).recover(grantor.email, grantor.recoveryCode, newPw);
    const g = new CapClient(baseUrl);
    await g.login(grantor.email, newPw);
    expect((await g.emergencyAccess()).trusted).toMatchObject([{ id, stale: true }]);
    expect((await grantee.c.emergencyAccess()).trustedBy).toMatchObject([{ id, stale: true }]);
    await expect(grantee.c.openEmergencyVault(id)).rejects.toThrow(/recovered/);
    // named again, the contact gets the new VK and reads the vault
    await g.removeEmergency(id);
    await g.putItem(newId(), 0, { title: "after" });
    const id2 = await g.addTrustedContact(await grantee.c.myContactCode(), "view", 3);
    await grantee.c.requestEmergency(id2);
    await g.approveEmergency(id2);
    await grantee.c.openEmergencyVault(id2);
    const s = await grantee.c.sync();
    expect(s.items.filter((i) => i.vault_id === g.accountId).map((i) => (i.body as { title: string }).title)).toEqual(["after"]);
  });
});
