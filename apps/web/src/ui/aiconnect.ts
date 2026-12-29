// ---------- Connect an AI (Security screen, #2329) ----------
// How an AI on the person's computer (the local MCP, cap-mcp) writes to the vault, one of two:
// - Approve each write: the MCP signs in as the person; every add or change asks for the master
//   password on a page on 127.0.0.1. Nothing is made on the server.
// - Automatic: a service account that may write only the shared vaults chosen here (never the
//   personal vault); no page, every use audited. Its token goes in the MCP settings.
// The choice is read from the service accounts (core/aimode.ts), the same as `cap mcp`.

import { type AiWriteMode, MCP_DEFAULT_SECRET_MODE, MCP_GUIDE_URL, MCP_INSTALL_COMMANDS, MCP_SECRET_MODES, type McpSecretMode, type ServiceAccountInfo, type VaultInfo, aiAccountName, aiConnection, mcpSettingsText } from "@cap/core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { explainAiConnect } from "./explain.ts";
import { client, items, state } from "./state.ts";
import { guarded } from "./install.ts";
import { copy } from "./pwcheck.ts";
import { rotateChecked, vaultLabel } from "./vaults.ts";

const ownedVaults = (): VaultInfo[] => client.vaults().filter((v) => v.kind === "shared" && v.role === "owner");
const itemCount = (vaultId: string) => [...items.values()].filter((it) => it.vault_id === vaultId && !it.deleted).length;
const shared = (id: string): VaultInfo => ({ id, kind: "shared", role: "owner" });

// #3363: the server's word decides the line (a 403 is a wrong master password only for invalid credentials)
const failure = (e: unknown): string => explainAiConnect(e) ?? explain(e);

/** A block of settings to paste, with a Copy button. */
function settingsBox(text: string, testid: string): HTMLElement {
  const cp = h("button", { type: "button", class: "ghost" }, "Copy settings");
  cp.addEventListener("click", () => void copy(text, cp));
  return h("div", {}, h("pre", { class: "ai-settings", translate: "no", "data-testid": testid }, text), h("div", { class: "row end" }, cp));
}

// #4616 (?984 → #4522): how cap-mcp hands a secret value to the AI, one of three; the choice goes in the settings as --secrets <mode>
const SECRET_CHOICES: Record<McpSecretMode, { name: string; sub: string }> = {
  confirm: { name: "Show to the AI after your master password", sub: "The AI may ask to see a password or code. Every time, a page on this computer asks for your master password first. Not for automatic (it stays at copy to clipboard)." },
  clipboard: { name: "Copy to the clipboard only (default)", sub: "The AI can copy a password to the clipboard for you to paste, but never sees it." },
  off: { name: "Never hand out secrets", sub: "No password, note or code leaves the vault through the AI, not even to the clipboard." },
};

export function aiConnectSection(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  let secrets: McpSecretMode = MCP_DEFAULT_SECRET_MODE;
  const secretRadios = MCP_SECRET_MODES.map(
    (m) => h("input", { type: "radio", name: "ai-secrets", value: m, checked: m === secrets, "data-testid": `ai-secrets-${m}` }) as HTMLInputElement,
  );
  const secretChoice = h(
    "fieldset",
    { class: "ai-choice", "data-testid": "ai-secrets" },
    h("legend", {}, "What the AI may do with passwords and codes"),
    ...MCP_SECRET_MODES.map((m, i) =>
      h("label", { class: "check" }, secretRadios[i], h("span", {}, h("strong", {}, SECRET_CHOICES[m].name), h("span", { class: "sub" }, SECRET_CHOICES[m].sub))),
    ),
    h("p", { class: "muted" }, "The settings below change with this choice (--secrets). The same on the command line: cap-mcp --secrets confirm, clipboard or off"),
  );
  let lastMode: AiWriteMode = "approve";
  let shownToken = "";
  const now = h("div", { class: "notice", role: "status", "data-testid": "ai-mode-now" });
  const radio = (value: AiWriteMode) =>
    h("input", { type: "radio", name: "ai-write-mode", value, "data-testid": `ai-mode-${value}` }) as HTMLInputElement;
  const rApprove = radio("approve");
  const rAuto = radio("auto");
  const choice = h(
    "fieldset",
    { class: "ai-choice" },
    h("legend", {}, "How the AI writes to your vault"),
    h(
      "label",
      { class: "check" },
      rApprove,
      h("span", {}, h("strong", {}, "Approve each write"), h("span", { class: "sub" }, "Every item the AI adds or changes waits for your master password on a page on this computer. Safest.")),
    ),
    h(
      "label",
      { class: "check" },
      rAuto,
      h("span", {}, h("strong", {}, "Automatic"), h("span", { class: "sub" }, "The AI adds and changes items without asking, only in the shared vaults you choose. Every use is recorded.")),
    ),
  );

  // --- approve each write ---
  const approvePanel = h("div", { "data-testid": "ai-panel-approve" });
  const toApprove = h("button", { type: "button", class: "primary", "data-testid": "ai-use-approve" }, "Use approve each write");

  // --- automatic ---
  const autoPanel = h("div", { "data-testid": "ai-panel-auto" });
  const picks = h("div", { class: "sa-picks", "data-testid": "ai-vaults" });
  const label = h("input", { type: "text", name: "ai-label", "aria-label": "Computer name", placeholder: "e.g. laptop", maxlength: "40", autocomplete: "off" });
  const days = h(
    "select",
    { name: "ai-days", "aria-label": "How long the token works" },
    h("option", { value: "30" }, "30 days"),
    h("option", { value: "90", selected: true }, "90 days"),
    h("option", { value: "365" }, "1 year"),
  );
  const master = h("input", { type: "password", name: "ai-master", autocomplete: "current-password" });
  const turnOn = h("button", { type: "button", class: "primary", "data-testid": "ai-use-auto" }, "Turn on automatic");
  const newVault = h("button", { type: "button", class: "ghost" }, "Create a shared vault");
  const shown = h("div", { hidden: true, "data-testid": "ai-token-box" });
  let boxes = new Map<string, HTMLInputElement>();
  let current: ServiceAccountInfo[] = [];

  const renderPicks = (preset: string[]) => {
    const owned = ownedVaults();
    const before = new Map([...boxes].map(([id, b]) => [id, b.checked]));
    boxes = new Map();
    if (!owned.length) {
      picks.replaceChildren(h("p", { class: "muted" }, "You own no shared vault yet. The AI is never given your personal vault: make a shared vault for what it may write."), h("div", { class: "row" }, newVault));
      return;
    }
    picks.replaceChildren(
      h("p", { class: "muted" }, "Vaults the AI may write without asking"),
      ...owned.map((v) => {
        const box = h("input", { type: "checkbox", checked: before.get(v.id) ?? preset.includes(v.id), "aria-label": vaultLabel(v) }) as HTMLInputElement;
        boxes.set(v.id, box);
        return h("div", { class: "sa-vault sa-pick", "data-vault": v.id }, h("label", { class: "check" }, box, h("span", {}, vaultLabel(v))), h("span", { class: "muted" }, `${itemCount(v.id)} items`));
      }),
      h("div", { class: "row" }, newVault),
    );
  };

  // the token is kept only while its settings are on screen (Done forgets it)
  const renderShown = () => {
    if (!shownToken) return ((shown.hidden = true), shown.replaceChildren());
    shown.replaceChildren(
      h("p", { class: "notice" }, "Copy these settings now. The token in them is not shown again. Keep the file private: anyone with the token can write to these vaults."),
      settingsBox(mcpSettingsText("auto", { token: shownToken, secrets }), "ai-settings-auto"),
      h("div", { class: "row end" }, h("button", { type: "button", class: "ghost", onclick: () => ((shownToken = ""), renderShown()) }, "Done")),
    );
    shown.hidden = false;
  };
  secretRadios.forEach((r) =>
    r.addEventListener("change", () => {
      if (!r.checked) return;
      secrets = r.value as McpSecretMode;
      renderApprove(lastMode);
      renderShown();
    }),
  );

  const showPanel = () => {
    approvePanel.hidden = !rApprove.checked;
    autoPanel.hidden = !rAuto.checked;
  };
  rApprove.addEventListener("change", showPanel);
  rAuto.addEventListener("change", showPanel);

  const renderApprove = (mode: AiWriteMode) => {
    lastMode = mode;
    approvePanel.replaceChildren(
      h("h3", {}, "Set up: approve each write"),
      h("p", { class: "muted" }, "1. With cap and cap-mcp installed (above), run this on that computer:"),
      h("pre", { class: "ai-settings", translate: "no" }, `cap login ${state.email}`),
      h("p", { class: "muted" }, "This sign-in ends after 12 hours without use, or after 7 days. When it has ended, run the command again."),
      h("p", { class: "muted" }, "2. Paste these settings into the AI app's MCP settings (Claude Desktop: claude_desktop_config.json; Claude Code: claude mcp add-json). They hold no secret."),
      settingsBox(mcpSettingsText("approve", { secrets }), "ai-settings-approve"),
      h("p", { class: "muted" }, "When the AI adds or changes an item, a page opens on 127.0.0.1 and asks for your master password. The same on the command line: cap mcp setup --write approve"),
      ...(mode === "auto"
        ? [h("p", { class: "notice" }, "Switching deletes the AI's service account: its token stops working at once and its vaults get new keys."), h("div", { class: "row end" }, toApprove)]
        : []),
    );
  };

  const renderAuto = (mode: AiWriteMode) => {
    autoPanel.replaceChildren(
      h("h3", {}, mode === "auto" ? "Change the vaults the AI may write" : "Set up: automatic"),
      picks,
      field("Computer name (optional)", label),
      field("How long the token works", days),
      field("Master password", master),
      ...(mode === "auto" ? [h("p", { class: "muted" }, "A new token is made and the old one stops working: paste the new settings afterwards.")] : []),
      h("div", { class: "row end" }, turnOn),
      shown,
      h("p", { class: "muted" }, "The same on the command line: cap mcp setup --write auto --vault <vault id>"),
    );
  };

  const load = async () => {
    await guarded(() => client.reloadVaults());
    const all = await guarded(() => client.serviceAccounts());
    if (!all) return;
    const c = aiConnection(all);
    current = c.accounts;
    if (c.mode === "approve") {
      now.replaceChildren(h("strong", {}, "Now: approve each write"), h("span", { class: "sub" }, "The AI asks for your master password before every change."));
    } else {
      now.replaceChildren(
        h("strong", {}, "Now: automatic"),
        h("span", { class: "sub" }, "The AI may write without asking in these vaults:"),
        ...c.writable.map((id) => h("span", { class: "sub", "data-testid": "ai-writable" }, vaultLabel(shared(id)))),
        ...c.accounts.map((a) =>
          h(
            "span",
            { class: "sub", "data-testid": "ai-account" },
            h("span", { translate: "no" }, a.name),
            h("span", {}, a.last_used_at ? `last used ${new Date(a.last_used_at).toLocaleString()}` : "never used"),
            h("span", {}, a.expires_at ? `expires ${new Date(a.expires_at).toLocaleDateString()}` : "no expiry"),
          ),
        ),
      );
    }
    if (!rApprove.checked && !rAuto.checked) (c.mode === "auto" ? rAuto : rApprove).checked = true;
    renderApprove(c.mode);
    renderPicks(c.writable);
    renderAuto(c.mode);
    showPanel();
  };

  const removeAi = async (accounts: ServiceAccountInfo[]) => {
    for (const a of accounts) await rotateChecked((o) => client.deleteServiceAccount(a.id, o));
  };

  toApprove.addEventListener("click", async () => {
    if (!confirm("Switch to approve each write? The AI's service account is deleted and its token stops working at once.")) return;
    err.set("");
    const done = busy(toApprove, "Switching…");
    try {
      await guarded(() => removeAi(current));
    } catch (e) {
      err.set(failure(e));
    }
    done();
    shownToken = "";
    renderShown();
    await load();
  });

  newVault.addEventListener("click", async () => {
    err.set("");
    const done = busy(newVault, "Creating…");
    try {
      const id = await guarded(() => client.createSharedVault());
      if (id) {
        await guarded(() => client.reloadVaults());
        renderPicks([]);
        boxes.get(id)?.click();
      }
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
    }
  });

  turnOn.addEventListener("click", async () => {
    err.set("");
    const vaults = [...boxes].filter(([, b]) => b.checked).map(([vaultId]) => ({ vaultId, role: "write" as const }));
    if (!vaults.length) return err.set("Choose at least one vault.");
    if (!master.value) return err.set("Enter your master password to turn on automatic writes.");
    const done = busy(turnOn, "Turning on…");
    try {
      const before = current;
      const r = await guarded(() => client.createServiceAccount(aiAccountName(label.value), state.email, master.value, { days: Number(days.value), vaults }));
      if (!r) return done();
      master.value = "";
      // the new token works before the old one goes, so the AI is never left without a way in
      await guarded(() => removeAi(before));
      done();
      await load();
      shownToken = r.token;
      renderShown();
    } catch (e) {
      done();
      err.set(failure(e));
      await load();
    }
  });

  const el = h(
    "div",
    { class: "section", "data-testid": "ai-connect" },
    h("h2", {}, "Connect an AI"),
    h(
      "p",
      { class: "muted" },
      "An AI assistant on your computer (Claude Desktop, Claude Code or another MCP app) can use your vault through the local MCP, cap-mcp. Choose how it may write.",
    ),
    // #4298: cap and cap-mcp have no installer yet: show the lines that work today, not just their names
    h("p", { class: "muted" }, "First install cap and cap-mcp on that computer from the published source (needs Node.js 22.18 or later and git):"),
    settingsBox(MCP_INSTALL_COMMANDS, "ai-install"),
    h("p", { class: "muted" }, h("a", { href: MCP_GUIDE_URL, target: "_blank", rel: "noopener" }, "Step-by-step guide")),
    now,
    choice,
    secretChoice,
    approvePanel,
    autoPanel,
    err,
  );
  return { el, load };
}
