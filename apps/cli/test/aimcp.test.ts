// #2329: cap mcp — the person chooses how the AI writes (approve each write / automatic).
import { describe, expect, it } from "vitest";
import { AI_ACCOUNT_NAME, type ServiceAccountInfo, type VaultInfo } from "@cap/core";
import { type AiMcpClient, mcpCommand } from "../src/aimcp.ts";

function fake(vaults: VaultInfo[], accounts: ServiceAccountInfo[] = []) {
  const made: { name: string; vaults: { vaultId: string; role: string }[]; days?: number }[] = [];
  const deleted: string[] = [];
  let n = 0;
  const client: AiMcpClient = {
    vaults: () => vaults,
    serviceAccounts: async () => accounts.filter((a) => !deleted.includes(a.id)),
    async createServiceAccount(name, _email, pw, opts) {
      if (pw !== "master") throw new Error("wrong master password");
      made.push({ name, vaults: opts.vaults, ...(opts.days ? { days: opts.days } : {}) });
      const id = `new${++n}`;
      accounts.push({ id, name, public_key: "", key_seal: "", created_at: 0, expires_at: null, last_used_at: null, vaults: opts.vaults.map((v) => ({ vault_id: v.vaultId, role: v.role })) });
      return { id, token: "capsa_TOKEN" };
    },
    async deleteServiceAccount(id) {
      deleted.push(id);
    },
  };
  let out = "";
  const deps = { client, email: "me@example.test", tor: false, askPassword: async () => "master", out: (s: string) => void (out += s) };
  return { deps, made, deleted, out: () => out };
}

const team: VaultInfo = { id: "TEAM", kind: "shared", role: "owner" };
const other: VaultInfo = { id: "OTHER", kind: "shared", role: "write" };
const personal: VaultInfo = { id: "ME", kind: "personal", role: "owner" };
const sa = (id: string, name: string, vault = "TEAM"): ServiceAccountInfo => ({
  id, name, public_key: "", key_seal: "", created_at: 0, expires_at: null, last_used_at: null, vaults: [{ vault_id: vault, role: "write" }],
});

describe("cap mcp (#2329)", () => {
  it("status: approve each write when there is no AI service account; a CI token does not count", async () => {
    const f = fake([team], [sa("ci", "CI")]);
    await mcpCommand([], {}, f.deps);
    expect(f.out()).toMatch(/approve each write/);
  });

  it("setup --write auto: a service account that writes only the chosen vaults, and settings with its token", async () => {
    const f = fake([personal, team, other]);
    await mcpCommand(["setup"], { write: "auto", vault: "TEAM", name: "laptop", days: "30" }, f.deps);
    expect(f.made).toEqual([{ name: `${AI_ACCOUNT_NAME}: laptop`, vaults: [{ vaultId: "TEAM", role: "write" }], days: 30 }]);
    const json = JSON.parse(f.out().slice(f.out().indexOf("{"), f.out().lastIndexOf("}") + 1));
    expect(json).toEqual({ mcpServers: { "cap-security": { command: "cap-mcp", env: { CAP_SERVICE_TOKEN: "capsa_TOKEN" } } } });
    expect(f.out()).toMatch(/may write only: TEAM/);
    const s = fake([team], [sa("x", `${AI_ACCOUNT_NAME}: laptop`)]);
    await mcpCommand(["status"], {}, s.deps);
    expect(s.out()).toMatch(/automatic.*TEAM/);
  });

  it("auto refuses the personal vault, a vault it does not own, and no vault at all", async () => {
    const f = fake([personal, team, other]);
    await expect(mcpCommand(["setup"], { write: "auto" }, f.deps)).rejects.toThrow(/yours: TEAM/);
    await expect(mcpCommand(["setup"], { write: "auto", vault: "ME" }, f.deps)).rejects.toThrow(/not a shared vault you own/);
    await expect(mcpCommand(["setup"], { write: "auto", vault: "TEAM,OTHER" }, f.deps)).rejects.toThrow(/OTHER: not a shared vault you own/);
    await expect(mcpCommand(["setup"], { write: "auto", vault: "TEAM", days: "0" }, f.deps)).rejects.toThrow(/--days/);
    expect(f.made).toEqual([]);
  });

  it("switching auto → auto makes the new account first, then deletes the old one", async () => {
    const f = fake([team], [sa("old", AI_ACCOUNT_NAME), sa("ci", "CI")]);
    await mcpCommand(["setup"], { write: "auto", vault: "TEAM" }, f.deps);
    expect(f.made.length).toBe(1);
    expect(f.deleted).toEqual(["old"]);
  });

  it("setup --write approve (and off) deletes only the AI accounts and prints settings without a secret", async () => {
    const f = fake([team], [sa("ai", AI_ACCOUNT_NAME), sa("ci", "CI")]);
    await mcpCommand(["setup"], { write: "approve" }, f.deps);
    expect(f.deleted).toEqual(["ai"]);
    expect(f.out()).toMatch(/approve each write/);
    expect(f.out()).toContain('"command": "cap-mcp"');
    expect(f.out()).not.toContain("CAP_SERVICE_TOKEN");
    const g = fake([team], [sa("ai2", `${AI_ACCOUNT_NAME}: pc`)]);
    await mcpCommand(["off"], {}, g.deps);
    expect(g.deleted).toEqual(["ai2"]);
    const t = fake([team]);
    t.deps.tor = true;
    await mcpCommand(["off"], {}, t.deps);
    expect(t.out()).toContain('"--tor"');
  });

  it("an unknown sub-command or mode prints the usage", async () => {
    const f = fake([team]);
    await expect(mcpCommand(["setup"], { write: "sometimes" }, f.deps)).rejects.toThrow(/usage:/);
    await expect(mcpCommand(["nope"], {}, f.deps)).rejects.toThrow(/usage:/);
  });
});
