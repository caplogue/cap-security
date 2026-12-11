// ---------- retired alias addresses ----------
// A relayed alias on the server's shared domains is never handed out twice: once its account is
// deleted the address is retired (alias_retired keeps only the SHA-256 of the lowercased address),
// so nobody else can take it and receive the old owner's mail (password resets above all).
import { sha256Hex } from "./util.ts";

/** The stored form of an address. */
export const retiredHash = (address: string) => sha256Hex(new TextEncoder().encode(address.trim().toLowerCase()));

/** true = the address belonged to a deleted account and must not be used again. */
export async function isRetired(db: D1Database, address: string): Promise<boolean> {
  return !!(await db.prepare("SELECT 1 AS x FROM alias_retired WHERE hash = ?").bind(await retiredHash(address)).first());
}

/** Rows per INSERT (one bound value each; D1 allows 100). */
const CHUNK = 90;

/** Statements that retire `addresses` (for a db.batch with the account's deletion). */
export async function retireStatements(db: D1Database, addresses: string[], now: number): Promise<D1PreparedStatement[]> {
  const hashes = [...new Set(await Promise.all(addresses.map(retiredHash)))];
  const out: D1PreparedStatement[] = [];
  for (let i = 0; i < hashes.length; i += CHUNK) {
    const part = hashes.slice(i, i + CHUNK);
    out.push(
      db
        .prepare(`INSERT INTO alias_retired (hash, retired_at) VALUES ${part.map(() => `(?, ${Math.floor(now)})`).join(", ")} ON CONFLICT(hash) DO NOTHING`)
        .bind(...part),
    );
  }
  return out;
}
