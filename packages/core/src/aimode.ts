// #2329: how an AI on this computer (the local MCP, cap-mcp) may write to the vault.
// The person chooses one of two, in the web vault ("Connect an AI") or with `cap mcp setup`:
//
// - "approve" (each write approved): the MCP signs in as the person (`cap login`). Every
//   add_item, update_item, delete_item, fill and reveal waits for the master password on the
//   local confirmation page (127.0.0.1). Nothing is made on the server.
// - "auto" (automatic): a service account that may write only the shared vaults chosen for it.
//   Its token goes in the MCP's env (CAP_SERVICE_TOKEN); writes need no page (the grant is the
//   approval) and every use is still audited. The personal vault is never given to it.
//
// The service account made for the AI is told from the others by its name (AI_ACCOUNT_NAME at
// the start), so the web and the CLI show the same choice without anything new on the server.
// Switching back to "approve" deletes those accounts (each vault they held gets a new key).

import type { ServiceAccountInfo } from "./client.ts";

export type AiWriteMode = "approve" | "auto";

/** The name of the service account an AI connection makes (a suffix after ": " names the computer). */
export const AI_ACCOUNT_NAME = "AI (local MCP)";

/** The MCP server's name in the generated settings. */
export const MCP_SERVER_NAME = "cap-security";

/** The command that starts the local MCP (apps/mcp-local, bin cap-mcp). */
export const MCP_COMMAND = "cap-mcp";

/**
 * How to put `cap` and `cap-mcp` on that computer today (#4298): from the published source. There is no
 * installer for them yet, so the screens and the guide show exactly these lines (Node.js 22.18 or later, git).
 */
/** One command (Node.js 22 or later, no git): the release's cap-security-cli.tgz (scripts/bundle-cli.mjs, #4380). */
export const MCP_INSTALL_COMMANDS = "npm install -g https://github.com/caplogue/cap-security/releases/latest/download/cap-security-cli.tgz";

/** The public guide for connecting an AI (the operator's site, /ai/setup/). */
export const MCP_GUIDE_URL = "https://example.com/ai/setup/";

/** The name for a new AI service account: "AI (local MCP)" or "AI (local MCP): <label>". */
export function aiAccountName(label?: string): string {
  const l = (label ?? "").trim();
  return l ? `${AI_ACCOUNT_NAME}: ${l}`.slice(0, 64) : AI_ACCOUNT_NAME;
}

/** Whether a service account was made for an AI connection (not a machine key, not a CI token). */
export function isAiAccount(sa: Pick<ServiceAccountInfo, "name" | "kind">): boolean {
  return sa.kind !== "machine" && (sa.name === AI_ACCOUNT_NAME || sa.name.startsWith(`${AI_ACCOUNT_NAME}:`));
}

export interface AiConnection {
  mode: AiWriteMode;
  /** the AI service accounts (empty in "approve") */
  accounts: ServiceAccountInfo[];
  /** vaults the AI may write without asking (every vault with role write of those accounts) */
  writable: string[];
}

/** The current choice, read from the account's service accounts. */
export function aiConnection(all: ServiceAccountInfo[]): AiConnection {
  const accounts = all.filter(isAiAccount);
  const writable = [...new Set(accounts.flatMap((a) => a.vaults.filter((v) => v.role === "write").map((v) => v.vault_id)))];
  return { mode: accounts.length ? "auto" : "approve", accounts, writable };
}

/**
 * How cap-mcp hands a secret value (a password, a note, a TOTP code) to the assistant: one of three, chosen by the
 * customer (?984 → #4522, #4616). The same names as apps/mcp-local/src/policy.ts SecretMode; it goes in the settings as
 * `--secrets <mode>`. A service account (automatic) is never "confirm": cap-mcp holds it at "clipboard".
 */
export type McpSecretMode = "confirm" | "clipboard" | "off";
export const MCP_SECRET_MODES: readonly McpSecretMode[] = ["confirm", "clipboard", "off"];
/** The mode the screens pick first (the same as cap-mcp with no --secrets). */
export const MCP_DEFAULT_SECRET_MODE: McpSecretMode = "clipboard";

export interface McpServerEntry {
  command: string;
  args?: string[];
  env?: Record<string, string>;
}

export interface McpSettingsOptions {
  token?: string;
  tor?: boolean;
  /** written as `--secrets <mode>` when given (#4616) */
  secrets?: McpSecretMode;
}

/**
 * The MCP settings to paste ({"mcpServers": {...}}, the shape Claude Desktop, Claude Code and
 * most MCP clients read). "approve" has no secret in it; "auto" carries the service account token.
 */
export function mcpSettings(mode: AiWriteMode, opts: McpSettingsOptions = {}): { mcpServers: Record<string, McpServerEntry> } {
  const entry: McpServerEntry = { command: MCP_COMMAND };
  const args = [...(opts.tor ? ["--tor"] : []), ...(opts.secrets ? ["--secrets", opts.secrets] : [])];
  if (args.length) entry.args = args;
  if (mode === "auto") {
    if (!opts.token) throw new Error("automatic mode needs the service account token");
    entry.env = { CAP_SERVICE_TOKEN: opts.token };
  }
  return { mcpServers: { [MCP_SERVER_NAME]: entry } };
}

/** The same as text, ready to paste. */
export const mcpSettingsText = (mode: AiWriteMode, opts: McpSettingsOptions = {}): string =>
  JSON.stringify(mcpSettings(mode, opts), null, 2);
