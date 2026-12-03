// Migration 0006 on a database that already holds v0.5 accounts and items:
// every account gets a personal vault, and its items move there unchanged and
// still decrypt with the account's VK (no re-encryption).
// D1 is SQLite, so the migration files run here on node:sqlite.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DEFAULT_KDF, decryptItem, deriveKek, deriveMasterKey, encryptItem, newId, newSalt, newVaultKey, toB64url, unwrapVaultKey, wrapVaultKey } from "@cap/core";

const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "migrations");
const files = readdirSync(dir).filter((f) => f.endsWith(".sql")).sort();
const run = (db: DatabaseSync, name: string) => db.exec(readFileSync(join(dir, name), "utf8"));

describe("migration 0006 (vaults)", () => {
  it("moves existing items into each account's personal vault without re-encrypting them", async () => {
    const db = new DatabaseSync(":memory:");
    db.exec("PRAGMA foreign_keys = ON");
    for (const f of files.filter((f) => f < "0006")) run(db, f);

    // two v0.5 accounts with items, written exactly as the v0.5 client did
    const accounts = [];
    for (const n of [0, 1]) {
      const id = newId();
      const salt = newSalt();
      const mk = await deriveMasterKey(`password number ${n}, long enough`, salt, { m: 1024 * 64, t: 3, p: 4 });
      const vk = newVaultKey();
      db.prepare(
        `INSERT INTO account (id, email, kdf_m, kdf_t, kdf_p, salt, auth_hash, wrapped_vk, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(id, `u${n}@example.com`, DEFAULT_KDF.m, DEFAULT_KDF.t, DEFAULT_KDF.p, toB64url(salt), "0".repeat(64),
        await wrapVaultKey(await deriveKek(mk), vk, id), 1000 + n);
      const items: { id: string; title: string }[] = [];
      for (const [seq, rev] of [[1, 1], [2, 3]] as const) {
        const itemId = newId();
        const title = `acct ${n} item ${seq}`;
        const enc = await encryptItem(vk, itemId, rev, { title });
        db.prepare(
          "INSERT INTO item (account_id, id, revision, seq, wrapped_ik, body, updated_at, deleted_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
        ).run(id, itemId, rev, seq, enc.wrapped_ik, enc.body, 2000);
        items.push({ id: itemId, title });
      }
      db.prepare("INSERT INTO item (account_id, id, revision, seq, wrapped_ik, body, updated_at, deleted_at) VALUES (?, ?, 2, 3, NULL, NULL, 3000, 3000)")
        .run(id, newId());
      accounts.push({ id, mk, items });
    }

    run(db, "0006_vaults.sql");

    for (const a of accounts) {
      expect(db.prepare("SELECT kind, created_at FROM vault WHERE id = ?").get(a.id)).toMatchObject({ kind: "personal" });
      expect(db.prepare("SELECT role, wrapped_vault_key FROM vault_member WHERE vault_id = ? AND account_id = ?").get(a.id, a.id))
        .toEqual({ role: "owner", wrapped_vault_key: null });
      const rows = db.prepare("SELECT vault_id, id, account_id, revision, seq, wrapped_ik, body, deleted_at FROM item WHERE vault_id = ? ORDER BY seq")
        .all(a.id) as { vault_id: string; id: string; account_id: string; revision: number; seq: number; wrapped_ik: string | null; body: string | null; deleted_at: number | null }[];
      expect(rows.map((r) => r.seq)).toEqual([1, 2, 3]);
      expect(rows[2]!.deleted_at).toBe(3000);
      // the personal vault key is the VK, unwrapped as before
      const acct = db.prepare("SELECT wrapped_vk FROM account WHERE id = ?").get(a.id) as { wrapped_vk: string };
      const vk = await unwrapVaultKey(await deriveKek(a.mk), acct.wrapped_vk, a.id);
      for (const [i, it] of a.items.entries()) {
        const r = rows[i]!;
        expect(r).toMatchObject({ id: it.id, account_id: a.id });
        expect(await decryptItem(vk, r.id, r.revision, { wrapped_ik: r.wrapped_ik!, body: r.body! })).toEqual({ title: it.title });
      }
    }
    expect((db.prepare("SELECT COUNT(*) AS n FROM item").get() as { n: number }).n).toBe(6);
    // the new key is per vault: the same item id may exist in two vaults
    const [a0, a1] = accounts;
    db.prepare("INSERT INTO item (vault_id, id, account_id, revision, seq, updated_at) VALUES (?, ?, ?, 1, 9, 1)").run(a1!.id, a0!.items[0]!.id, a1!.id);
    // and an item cannot point at a vault that does not exist
    expect(() => db.prepare("INSERT INTO item (vault_id, id, revision, seq, updated_at) VALUES (?, ?, 1, 1, 1)").run(newId(), newId())).toThrow(/FOREIGN KEY/);
  });
});
