// Locking while a sync or an unlock is still on the network: nothing decrypted
// may come back into memory after the lock, and the vault must stay locked.
// Uses a fake CapClient whose calls wait until the test releases them.
import { describe, expect, it, vi } from "vitest";

const gates: Array<() => void> = [];
const held = () => new Promise<void>((r) => gates.push(r));
const release = () => gates.splice(0).forEach((r) => r());

vi.mock("@cap/core", async (orig) => {
  const real = await orig<typeof import("@cap/core")>();
  class FakeClient {
    personalVaultId = "pv";
    accountId = "acct";
    constructor(_server: string, _token: string | null) {}
    async unlock() {
      await held();
    }
    async sync() {
      await held();
      return {
        items: [{ vault_id: "pv", id: "a", revision: 1, updated_at: 1, deleted: false, body: { title: "Bank", password: "pw-secret" } }],
        cursors: { pv: 1 },
      };
    }
    async rotateDue() {}
    lock() {}
  }
  return { ...real, CapClient: FakeClient };
});

const { Vault } = await import("../src/vault.ts");
const session = { server: "https://vault.example.test", email: "a@example.test", token: "t" };
const tick = () => new Promise((r) => setTimeout(r, 0));
const itemsOf = (v: object) => (v as unknown as { items: Map<string, unknown> }).items;

async function unlocked() {
  const v = new Vault(session, () => Date.now(), 15 * 60_000);
  const p = v.tryUnlock("pw");
  await tick();
  release();
  expect(await p).toBeNull();
  return v;
}

describe("Vault: lock during a request in flight", () => {
  it("a sync that finishes after lock() does not refill decrypted items", async () => {
    const v = await unlocked();
    const p = v.all();
    await tick();
    v.lock();
    release();
    await expect(p).rejects.toThrow(/locked/);
    expect(itemsOf(v).size).toBe(0);
    expect(v.unlocked).toBe(false);
  });

  it("an unlock that finishes after lock() leaves the vault locked", async () => {
    const v = new Vault(session, () => Date.now(), 15 * 60_000);
    const p = v.tryUnlock("pw");
    await tick();
    v.lock();
    release();
    expect(await p).not.toBeNull();
    expect(v.unlocked).toBe(false);
  });
});
