// ---------- service accounts (Security screen, v1.1) ----------
// A token for the cap command line, the local MCP or a CI job: it opens only the
// shared vaults chosen here (read only or can edit), without a master password.
// The items are decrypted on the machine that holds the token; the server only
// knows a hash of its sign-in key. Taking a vault away (or deleting the account)
// gives that vault a new key, so an old copy of the token opens nothing.

import { ApiError, type ServiceAccountInfo, type VaultInfo } from "@cap/core";
import { busy, errorBox, explain, field, h } from "./dom.ts";
import { client, items, state } from "./state.ts";
import { guarded } from "./install.ts";
import { copy } from "./pwcheck.ts";
import { rotateChecked, vaultLabel } from "./vaults.ts";

type Role = "read" | "write";
const ROLE_LABEL: Record<Role, string> = { write: "can edit", read: "read only" };

const roleSelect = (label: string, value: Role = "read") =>
  h(
    "select",
    { "aria-label": label },
    h("option", { value: "read", selected: value === "read" }, "read only"),
    h("option", { value: "write", selected: value === "write" }, "can edit"),
  ) as HTMLSelectElement;

/** Shared vaults this account owns: only an owner can give a vault to a service account. */
const ownedVaults = (): VaultInfo[] => client.vaults().filter((v) => v.kind === "shared" && v.role === "owner");

const itemCount = (vaultId: string) => [...items.values()].filter((it) => it.vault_id === vaultId && !it.deleted).length;

function expiryText(sa: ServiceAccountInfo): string {
  if (sa.expires_at === null) return "no expiry";
  if (sa.expires_at <= Date.now()) return "expired";
  return `expires ${new Date(sa.expires_at).toLocaleDateString()}`;
}

function failure(e: unknown): string {
  if (e instanceof ApiError && e.status === 403) return "Wrong master password.";
  if (e instanceof ApiError && e.status === 429) return "Too many service accounts. Delete one first.";
  if (e instanceof ApiError && e.status === 409) return "A vault's key changed meanwhile. Try again.";
  return explain(e);
}

export function serviceSection(): { el: HTMLElement; load: () => Promise<void> } {
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "service-accounts" });
  const name = h("input", { type: "text", name: "sa-name", "aria-label": "Name", placeholder: "e.g. CI, Claude Code", maxlength: "64", autocomplete: "off" });
  const picks = h("div", { class: "sa-picks", "data-testid": "service-vaults" });
  const days = h(
    "select",
    { name: "sa-days", "aria-label": "How long the token works" },
    h("option", { value: "30" }, "30 days"),
    h("option", { value: "90", selected: true }, "90 days"),
    h("option", { value: "365" }, "1 year"),
  );
  const master = h("input", { type: "password", name: "sa-master", autocomplete: "current-password" });
  const create = h("button", { type: "button", class: "primary" }, "Create service account");
  const newVault = h("button", { type: "button", class: "ghost" }, "Create a shared vault");
  const shown = h("div", { hidden: true, "data-testid": "service-token-box" });
  let chosen = new Map<string, { box: HTMLInputElement; role: HTMLSelectElement }>();

  const vaultLine = (v: VaultInfo) => `${vaultLabel(v)}`;

  /** The vault picker of the form: one checkbox and one role per owned shared vault. */
  const renderPicks = () => {
    const owned = ownedVaults();
    const before = new Map([...chosen].map(([id, x]) => [id, { checked: x.box.checked, role: x.role.value as Role }]));
    chosen = new Map();
    if (!owned.length) {
      picks.replaceChildren(h("p", { class: "muted" }, "You own no shared vault yet. A service account opens shared vaults only, never your personal vault."), h("div", { class: "row" }, newVault));
      return;
    }
    picks.replaceChildren(
      h("p", { class: "muted" }, "Vaults it may open"),
      ...owned.map((v) => {
        const prev = before.get(v.id);
        const box = h("input", { type: "checkbox", checked: prev?.checked ?? false, "aria-label": vaultLine(v) }) as HTMLInputElement;
        const role = roleSelect(`Role in ${vaultLine(v)}`, prev?.role ?? "read");
        chosen.set(v.id, { box, role });
        return h(
          "div",
          { class: "sa-vault sa-pick", "data-vault": v.id },
          h("label", { class: "check" }, box, h("span", {}, vaultLine(v))),
          h("span", { class: "muted" }, `${itemCount(v.id)} items`),
          role,
        );
      }),
      h("div", { class: "row" }, newVault),
    );
  };

  const act = async (f: () => Promise<unknown>, ask?: string) => {
    if (ask && !confirm(ask)) return;
    err.set("");
    try {
      await guarded(f);
    } catch (e) {
      err.set(failure(e));
    }
    await load();
  };

  const row = (sa: ServiceAccountInfo) => {
    const owned = ownedVaults();
    const free = owned.filter((v) => !sa.vaults.some((g) => g.vault_id === v.id));
    const addSel = h("select", { "aria-label": `Vault to give ${sa.name}` }, ...free.map((v) => h("option", { value: v.id }, vaultLine(v)))) as HTMLSelectElement;
    const addRole = roleSelect(`Role for ${sa.name}`);
    const give = h("button", { type: "button", class: "ghost", onclick: () => act(() => client.grantServiceAccount(sa.id, addSel.value, addRole.value as Role)) }, "Add vault");
    const del = h(
      "button",
      {
        type: "button",
        class: "danger",
        onclick: () =>
          act(
            () => rotateChecked((o) => client.deleteServiceAccount(sa.id, o)),
            `Delete “${sa.name}”? Its token stops working at once, and the vaults it could open get new keys.`,
          ),
      },
      "Delete",
    );
    return h(
      "li",
      { class: "sa", "data-testid": "service-account" },
      h(
        "div",
        { class: "sa-head" },
        h(
          "span",
          { class: "dev" },
          h("strong", { translate: "no" }, sa.name),
          // #1628: a machine key (cap machine add) reads one vault and never writes
          sa.kind === "machine" ? h("span", { class: "sub", "data-testid": "machine-key" }, "machine key · read only") : null,
          // #1818: made before service accounts had a post-quantum key: its vault keys stay X25519-sealed
          sa.pq === false ? h("span", { class: "sub", "data-testid": "sa-old-key" }, "old key (not post-quantum): make a new one and delete this") : null,
          h("span", { class: "sub" }, `created ${new Date(sa.created_at).toLocaleString()}`),
          h(
            "span",
            { class: "sub" },
            sa.last_used_at ? `last used ${new Date(sa.last_used_at).toLocaleString()}${sa.last_used_ip ? ` from ${sa.last_used_ip}` : ""}` : "never used",
          ),
          h("span", { class: "sub" }, expiryText(sa)),
        ),
        del,
      ),
      h(
          "ul",
          { class: "sa-vaults" },
          ...sa.vaults.map((g) => {
            const v: VaultInfo = { id: g.vault_id, kind: "shared", role: "owner" };
            const mine = owned.some((o) => o.id === g.vault_id);
            const role = roleSelect(`Role of ${sa.name} in ${vaultLine(v)}`, g.role);
            role.disabled = !mine || sa.kind === "machine";
            role.addEventListener("change", () => void act(() => client.grantServiceAccount(sa.id, g.vault_id, role.value as Role)));
            return h(
              "li",
              { class: "sa-vault", "data-vault": g.vault_id },
              h("span", {}, vaultLine(v)),
              role,
              mine
                ? h(
                    "button",
                    {
                      type: "button",
                      class: "ghost",
                      onclick: () =>
                        act(
                          () => rotateChecked((o) => client.revokeServiceVault(sa.id, g.vault_id, o)),
                          `Take ${vaultLine(v)} away from “${sa.name}”? The vault gets a new key; the token can no longer open it.`,
                        ),
                    },
                    "Remove",
                  )
                : null,
            );
          }),
          sa.vaults.length ? null : h("li", { class: "muted" }, "No vault: this token opens nothing."),
        ),
      free.length && sa.kind !== "machine" ? h("div", { class: "sa-vault sa-add" }, addSel, addRole, give) : null,
    );
  };

  const load = async () => {
    await guarded(() => client.reloadVaults());
    renderPicks();
    const r = await guarded(() => client.serviceAccounts());
    if (!r) return;
    list.replaceChildren(...r.map(row));
    if (!r.length) list.append(h("li", { class: "muted pk" }, "No service accounts."));
  };

  newVault.addEventListener("click", async () => {
    err.set("");
    const done = busy(newVault, "Creating…");
    try {
      const id = await guarded(() => client.createSharedVault());
      if (id) {
        await load();
        const c = chosen.get(id);
        if (c) c.box.checked = true;
      }
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
    }
  });

  create.addEventListener("click", async () => {
    err.set("");
    const vaults = [...chosen].filter(([, x]) => x.box.checked).map(([vaultId, x]) => ({ vaultId, role: x.role.value as Role }));
    if (!name.value.trim()) return err.set("Give the service account a name.");
    if (!vaults.length) return err.set("Choose at least one vault.");
    if (!master.value) return err.set("Enter your master password to create a service account.");
    const done = busy(create, "Creating…");
    try {
      const r = await guarded(() => client.createServiceAccount(name.value.trim(), state.email, master.value, { days: Number(days.value), vaults }));
      done();
      if (!r) return;
      name.value = "";
      master.value = "";
      for (const x of chosen.values()) x.box.checked = false;
      const cp = h("button", { type: "button", class: "ghost" }, "Copy");
      cp.addEventListener("click", () => void copy(r.token, cp));
      const hide = h("button", { type: "button", class: "ghost", onclick: () => ((shown.hidden = true), shown.replaceChildren()) }, "Done");
      shown.replaceChildren(
        h("p", { class: "notice" }, "Copy this token now. It is not shown again, and the server cannot make it again."),
        h("code", { class: "recovery", translate: "no", "data-testid": "service-token" }, r.token),
        h("div", { class: "row end" }, cp, hide),
        h("p", { class: "muted" }, "Command line: put it in the environment variable CAP_SERVICE_TOKEN, then run cap ls, cap get, cap run."),
        h("p", { class: "muted" }, "Local MCP: set CAP_SERVICE_TOKEN in the MCP server's environment (env in the MCP settings)."),
        h("p", { class: "muted" }, "Keep it like a password: anyone with the token can open these vaults."),
      );
      shown.hidden = false;
      await load();
    } catch (e) {
      done();
      err.set(failure(e));
    }
  });

  const el = h(
    "div",
    { class: "section" },
    h("h2", {}, "Service accounts"),
    h(
      "p",
      { class: "muted" },
      "A service account token lets the cap command line, the local MCP (an AI assistant on your computer) or a CI job open the shared vaults you choose here, without your master password.",
    ),
    h("p", { class: "muted" }, "The items are decrypted on the computer that holds the token. The server cannot read them, and a token never opens your personal vault."),
    h("p", { class: "muted" }, "Removing a vault from a service account, or deleting it, gives that vault a new key."),
    list,
    h("h3", {}, "New service account"),
    field("Name", name),
    picks,
    field("How long the token works", days),
    field("Master password", master),
    h("div", { class: "row end" }, create),
    shown,
    err,
  );
  return { el, load };
}
