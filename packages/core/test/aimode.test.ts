import { describe, expect, it } from "vitest";
import { AI_ACCOUNT_NAME, aiAccountName, aiConnection, isAiAccount, mcpSettings, mcpSettingsText } from "../src/aimode.ts";
import type { ServiceAccountInfo } from "../src/client.ts";

const sa = (name: string, vaults: ServiceAccountInfo["vaults"], kind: ServiceAccountInfo["kind"] = null): ServiceAccountInfo => ({
  id: name, name, public_key: "", key_seal: "", created_at: 0, expires_at: null, last_used_at: null, kind, vaults,
});

describe("#2329 AI write mode (approve each write / automatic)", () => {
  it("names and recognises the AI service account; CI tokens and machine keys are not it", () => {
    expect(aiAccountName()).toBe(AI_ACCOUNT_NAME);
    expect(aiAccountName(" laptop ")).toBe(`${AI_ACCOUNT_NAME}: laptop`);
    expect(aiAccountName("x".repeat(100)).length).toBe(64);
    expect(isAiAccount(sa(AI_ACCOUNT_NAME, []))).toBe(true);
    expect(isAiAccount(sa(`${AI_ACCOUNT_NAME}: laptop`, []))).toBe(true);
    expect(isAiAccount(sa("CI", []))).toBe(false);
    expect(isAiAccount(sa(`${AI_ACCOUNT_NAME}X`, []))).toBe(false);
    expect(isAiAccount(sa(AI_ACCOUNT_NAME, [], "machine"))).toBe(false);
  });

  it("no AI account = approve each write; one = automatic, with only its writable vaults", () => {
    expect(aiConnection([sa("CI", [{ vault_id: "v1", role: "write" }])])).toEqual({ mode: "approve", accounts: [], writable: [] });
    const c = aiConnection([
      sa("CI", [{ vault_id: "v9", role: "write" }]),
      sa(aiAccountName("a"), [{ vault_id: "v1", role: "write" }, { vault_id: "v2", role: "read" }]),
      sa(aiAccountName("b"), [{ vault_id: "v1", role: "write" }, { vault_id: "v3", role: "write" }]),
    ]);
    expect(c.mode).toBe("auto");
    expect(c.accounts.map((a) => a.name)).toEqual([aiAccountName("a"), aiAccountName("b")]);
    expect(c.writable).toEqual(["v1", "v3"]);
  });

  it("MCP settings: approve has no secret; auto carries the token; --tor is passed on", () => {
    expect(mcpSettings("approve")).toEqual({ mcpServers: { "cap-security": { command: "cap-mcp" } } });
    expect(mcpSettings("auto", { token: "cap_sa_x", tor: true })).toEqual({
      mcpServers: { "cap-security": { command: "cap-mcp", args: ["--tor"], env: { CAP_SERVICE_TOKEN: "cap_sa_x" } } },
    });
    expect(() => mcpSettings("auto")).toThrow(/token/);
    expect(JSON.parse(mcpSettingsText("approve"))).toEqual(mcpSettings("approve"));
    // #4616: the secrets mode the customer picks goes in args as --secrets <mode>
    expect(mcpSettings("approve", { secrets: "confirm" }).mcpServers["cap-security"].args).toEqual(["--secrets", "confirm"]);
    expect(mcpSettings("approve", { tor: true, secrets: "off" }).mcpServers["cap-security"].args).toEqual(["--tor", "--secrets", "off"]);
    expect(mcpSettings("auto", { token: "t", secrets: "clipboard" }).mcpServers["cap-security"]).toEqual({ command: "cap-mcp", args: ["--secrets", "clipboard"], env: { CAP_SERVICE_TOKEN: "t" } });
  });
});
