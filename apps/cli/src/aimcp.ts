// #2329: cap mcp — choose how the local MCP (an AI on this computer) writes to the vault.
//   cap mcp [status]                                 the current choice and the vaults the AI may write
//   cap mcp setup --write approve                    each write approved on the local page (deletes the AI service account)
//   cap mcp setup --write auto --vault <id>[,<id>…] [--name LABEL] [--days N]
//                                                    a service account that writes only those vaults, no page
//   cap mcp off                                      the same as --write approve
// Both print the MCP settings to paste. The same choice is in the web vault (Security → Connect an AI).
import { type AiWriteMode, type ServiceAccountInfo, type VaultInfo, aiAccountName, aiConnection, mcpSettingsText } from "@cap/core";

/** The part of CapClient this command uses (a fake in the tests). */
export interface AiMcpClient {
  vaults(): VaultInfo[];
  serviceAccounts(): Promise<ServiceAccountInfo[]>;
  createServiceAccount(
    name: string,
    email: string,
    masterPassword: string,
    opts: { days?: number; vaults: { vaultId: string; role: "read" | "write" }[] },
  ): Promise<{ id: string; token: string }>;
  deleteServiceAccount(serviceId: string): Promise<void>;
}

export interface AiMcpDeps {
  client: AiMcpClient;
  email: string;
  /** the saved session goes through Tor: the MCP must too */
  tor: boolean;
  askPassword: (prompt: string) => Promise<string>;
  out: (s: string) => void;
}

export const MCP_USAGE = `usage:
  cap mcp [status]
  cap mcp setup --write approve
  cap mcp setup --write auto --vault <id>[,<id>…] [--name LABEL] [--days N]
  cap mcp off`;

const vaultText = (ids: string[]) => (ids.length ? ids.join(", ") : "none");

/** Shared vaults this account owns: the only ones it can give to a service account. */
const ownedShared = (c: AiMcpClient) => c.vaults().filter((v) => v.kind === "shared" && v.role === "owner");

async function removeAccounts(d: AiMcpDeps, accounts: ServiceAccountInfo[]) {
  for (const a of accounts) {
    await d.client.deleteServiceAccount(a.id);
    d.out(`Deleted the AI service account ${a.name} (${a.id.slice(0, 6)}); its token no longer works and its vaults have new keys.\n`);
  }
}

export async function mcpCommand(pos: string[], flags: Record<string, string | true>, d: AiMcpDeps): Promise<void> {
  const sub = pos[0] ?? "status";
  if (sub === "status") {
    const c = aiConnection(await d.client.serviceAccounts());
    if (c.mode === "approve") {
      d.out("AI writes: approve each write (the local MCP signs in as you; every change asks for the master password on a local page).\n");
      d.out("Switch with: cap mcp setup --write auto --vault <id>\n");
      return;
    }
    d.out(`AI writes: automatic (service account; no page). Vaults it may write: ${vaultText(c.writable)}\n`);
    for (const a of c.accounts) d.out(`    ${a.id}  ${a.name}  ${a.vaults.map((v) => `${v.vault_id}:${v.role}`).join(", ")}\n`);
    d.out("Switch with: cap mcp setup --write approve   (or cap mcp off)\n");
    return;
  }
  let mode: AiWriteMode;
  if (sub === "off") mode = "approve";
  else if (sub === "setup" && (flags.write === "approve" || flags.write === "auto")) mode = flags.write;
  else throw new Error(MCP_USAGE);

  const before = aiConnection(await d.client.serviceAccounts());
  if (mode === "approve") {
    await removeAccounts(d, before.accounts);
    d.out(
      "AI writes: approve each write.\n\nRun `cap login <email>` on this computer once, then put this in the MCP settings " +
        "(Claude Desktop: claude_desktop_config.json; Claude Code: claude mcp add-json cap-security '<the cap-security part>'):\n\n" +
        mcpSettingsText("approve", { tor: d.tor }) +
        "\n\nEvery add_item, update_item and delete_item opens a page on 127.0.0.1 that asks for your master password.\n",
    );
    return;
  }

  const spec = typeof flags.vault === "string" ? flags.vault : "";
  const owned = ownedShared(d.client);
  if (!spec) {
    throw new Error(
      `--vault: name the shared vaults the AI may write without asking (yours: ${vaultText(owned.map((v) => v.id))}; ` +
        "make one with cap vaults new). The personal vault cannot be given to an AI.",
    );
  }
  const ids = [...new Set(spec.split(",").map((x) => x.trim()).filter(Boolean))];
  for (const id of ids) if (!owned.some((v) => v.id === id)) throw new Error(`--vault ${id}: not a shared vault you own (see cap vaults)`);
  const days = typeof flags.days === "string" ? Number(flags.days) : undefined;
  if (days !== undefined && (!Number.isInteger(days) || days < 1 || days > 365)) throw new Error("--days: 1 to 365");
  const pw = await d.askPassword("Master password (again, to make the AI's service account): ");
  const name = aiAccountName(typeof flags.name === "string" ? flags.name : undefined);
  const r = await d.client.createServiceAccount(name, d.email, pw, { vaults: ids.map((vaultId) => ({ vaultId, role: "write" })), ...(days ? { days } : {}) });
  // the new one works before the old ones go, so the AI is never left without a way in
  await removeAccounts(d, before.accounts);
  d.out(
    `AI writes: automatic. Service account ${r.id} (${name}) may write only: ${vaultText(ids)}\n\n` +
      "Put this in the MCP settings (it holds the token: keep the file private, never commit it; the token is shown once):\n\n" +
      mcpSettingsText("auto", { token: r.token, tor: d.tor }) +
      "\n\nThe AI adds and changes items in those vaults without a page; every use is audited. Other vaults are refused.\n",
  );
}
