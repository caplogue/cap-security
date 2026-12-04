// ---------- shared vaults and members (v0.8) ----------
// A member is added by the contact code they hand over. Before the vault key is
// sealed to the key in the code, both people compare the key's fingerprint:
// the owner reads it here, the member reads it from their own Sharing screen.
// A server that swapped the key would make the two numbers differ.

import { ApiError, type ContactPreview, type VaultInfo, type VaultMember, type VaultRole } from "@cap/core";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, items } from "./state.ts";
import { load } from "./autolock.ts";
import { guarded, refresh } from "./install.ts";
import { header, matches, renderList } from "./screens.ts";
import { at, go } from "./router.ts";
import { navOn } from "./shell.ts";
import { copy } from "./pwcheck.ts";

export function vaultOf(id: string): VaultInfo {
  return client.vaults().find((v) => v.id === id) ?? { id, kind: "shared", role: "read" };
}

export function vaultLabel(v: VaultInfo): string {
  if (v.kind === "personal") return "Personal vault";
  return `Shared vault ${v.id.slice(0, 6)}`;
}

const ROLE_LABEL: Record<VaultRole, string> = { owner: "owner", write: "can edit", read: "read only" };

/**
 * The Sharing pages: "you" = your fingerprint and contact code (/sharing), "vaults" = the shared
 * vaults and creating one (/sharing/vaults), or one vault's members (/sharing/vaults/<id>).
 */
export async function renderSharing(notice = "", page: "you" | "vaults" | string = "you") {
  const vaultId = page !== "you" && page !== "vaults" ? page : "";
  navOn(page === "you" ? "sharing/you" : "sharing/vaults");
  at(page === "you" ? "/sharing" : vaultId ? `/sharing/vaults/${vaultId}` : "/sharing/vaults");
  const err = errorBox();
  const vaultsBox = h("div", { "data-testid": "shared-vaults" });
  const myFp = h("code", { class: "recovery", "data-testid": "my-fingerprint" });
  const myCode = h("code", { class: "recovery", "data-testid": "my-contact-code" });
  const copyCode = h("button", { type: "button", class: "ghost" }, "Copy code");
  copyCode.addEventListener("click", () => void copy(myCode.textContent ?? "", copyCode));
  const create = h("button", { type: "button", class: "primary" }, "Create a shared vault");

  const memberRow = (v: VaultInfo, m: VaultMember, reload: () => Promise<void>) => {
    const me = m.account_id === client.accountId;
    const owner = v.role === "owner";
    const roleSel = h(
      "select",
      { "aria-label": `Role of ${m.email}` },
      ...(["owner", "write", "read"] as const).map((r) => h("option", { value: r, selected: r === m.role }, ROLE_LABEL[r])),
    );
    roleSel.addEventListener("change", async () => {
      err.set("");
      try {
        await guarded(() => client.setVaultMemberRole(v.id, m.account_id, roleSel.value as VaultRole));
        await guarded(() => client.reloadVaults());
      } catch (e) {
        err.set(e instanceof ApiError && e.status === 409 ? "A shared vault needs at least one owner." : explain(e));
      }
      await reload();
    });
    const remove = h("button", { type: "button", class: "danger" }, "Remove");
    remove.addEventListener("click", async () => {
      if (!confirm(`Remove ${m.email} from this vault? A new vault key is made and every item key is re-encrypted on this device, so ${m.email} cannot open anything written from now on. They may still remember what they already saw: change those passwords if that matters.`)) return;
      err.set("");
      const done = busy(remove, "Re-encrypting…");
      try {
        await guarded(() => client.removeVaultMember(v.id, m.account_id));
      } catch (e) {
        done();
        err.set(explain(e));
      }
      await reload();
    });
    return h(
      "li",
      { class: "pk" },
      h(
        "span",
        { class: "dev" },
        h("strong", {}, h("span", { translate: "no" }, m.email), me ? " (you)" : ""),
        h("span", { class: "tag" }, ROLE_LABEL[m.role]),
        h("span", { class: "sub fp" }, `Fingerprint ${m.fingerprint}`),
      ),
      owner && !me ? h("span", { class: "row end" }, roleSel, remove) : owner ? h("span", { class: "row end" }, roleSel) : null,
    );
  };

  const addForm = (v: VaultInfo, reload: () => Promise<void>) => {
    const code = h("input", { type: "text", name: "member-code", "aria-label": "Their contact code", placeholder: "Their contact code", autocomplete: "off", spellcheck: "false" });
    const role = h("select", { name: "member-role", "aria-label": "Role in this vault" }, h("option", { value: "write" }, "can edit"), h("option", { value: "read" }, "read only"), h("option", { value: "owner" }, "owner"));
    const check = h("button", { type: "button", class: "ghost" }, "Check code");
    const confirmBox = h("div", { hidden: true, class: "confirm-fp", "data-testid": "fingerprint-check" });
    let preview: ContactPreview | null = null;
    check.addEventListener("click", async () => {
      err.set("");
      confirmBox.hidden = true;
      preview = null;
      // the code that was checked is the code that gets added, even if the field is edited afterwards
      const checked = code.value.trim();
      if (!checked) return err.set("Paste the contact code they gave you (Sharing → Your contact code on their side).");
      try {
        preview = (await guarded(() => client.previewContact(checked))) ?? null;
      } catch (e) {
        return err.set(
          e instanceof ApiError && e.status === 404
            ? "No account matches this contact code. Ask them to copy it again."
            : e instanceof Error && /contact code/.test(e.message)
              ? "That is not a valid contact code."
              : explain(e),
        );
      }
      if (!preview) return;
      const p = preview;
      const ok = h("input", { type: "checkbox", name: "fingerprint-ok" });
      const add = h("button", { type: "button", class: "primary", disabled: true }, "Add member");
      ok.addEventListener("change", () => (add.disabled = !ok.checked));
      add.addEventListener("click", async () => {
        err.set("");
        const done = busy(add, "Adding…");
        try {
          await guarded(() => client.addVaultMember(v.id, checked, role.value as VaultRole));
          code.value = "";
          confirmBox.hidden = true;
        } catch (e) {
          done();
          return err.set(e instanceof ApiError && e.status === 409 ? `${p.email} is already a member.` : explain(e));
        }
        await reload();
      });
      confirmBox.replaceChildren(
        h("p", {}, "This code belongs to ", h("strong", {}, p.email), ". Its key fingerprint is:"),
        h("code", { class: "recovery", "data-testid": "member-fingerprint" }, p.fingerprint),
        h(
          "p",
          { class: "muted" },
          `Ask ${p.email} to read the fingerprint on their own Sharing screen — in person, by phone or by video, not by a message sent through this server. Add them only if every digit matches.`,
        ),
        h("label", { class: "check" }, ok, h("span", {}, `${p.email} read me the same fingerprint`)),
        h("div", { class: "row end" }, add),
      );
      confirmBox.hidden = false;
    });
    return h("div", { class: "add-member" }, h("h3", {}, "Add a member"), field("Contact code", code), h("div", { class: "row" }, role, check), confirmBox);
  };

  const vaultCard = (v: VaultInfo): HTMLElement => {
    const box = h("div", { class: "section", "data-testid": `vault-${v.id}` });
    const list = h("ul", { class: "items", "data-testid": "members" });
    const count = [...items.values()].filter((it) => it.vault_id === v.id).length;
    const reload = async () => {
      await guarded(refresh);
      await renderSharing("", v.id);
    };
    const load = async () => {
      try {
        const ms = await guarded(() => client.vaultMembers(v.id));
        if (!ms) return;
        list.replaceChildren(...ms.map((m) => memberRow(v, m, reload)));
      } catch (e) {
        err.set(explain(e));
      }
    };
    void load();
    box.append(
      h("p", { class: "muted" }, `You: ${ROLE_LABEL[v.role]} · ${count} item${count === 1 ? "" : "s"}`),
      h("h2", {}, "Members"),
      list,
      v.role === "owner" ? addForm(v, reload) : "",
    );
    return box;
  };

  const draw = () => {
    const shared = client.vaults().filter((v) => v.kind === "shared");
    if (vaultId) {
      const v = shared.find((x) => x.id === vaultId);
      vaultsBox.replaceChildren(v ? vaultCard(v) : h("p", { class: "muted" }, "This shared vault is not open to you."));
      return;
    }
    vaultsBox.replaceChildren(
      h(
        "ul",
        { class: "items" },
        ...shared.map((v) => {
          const count = [...items.values()].filter((it) => it.vault_id === v.id).length;
          return h(
            "li",
            { class: "item-row" },
            h(
              "a",
              { class: "item", href: `/sharing/vaults/${v.id}`, "data-testid": `open-vault-${v.id}`, onclick: (ev: Event) => {
                const e = ev as MouseEvent;
                if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) return;
                e.preventDefault();
                go(`/sharing/vaults/${v.id}`);
              } },
              h("span", { class: "title" }, vaultLabel(v)),
              h("span", { class: "sub" }, `You: ${ROLE_LABEL[v.role]} · ${count} item${count === 1 ? "" : "s"}`),
            ),
          );
        }),
      ),
    );
    if (!shared.length) vaultsBox.append(h("p", { class: "muted" }, "You are not in any shared vault yet."));
  };

  create.addEventListener("click", async () => {
    err.set("");
    const done = busy(create, "Creating…");
    try {
      const before = new Set(client.vaults().map((v) => v.id));
      await guarded(() => client.createSharedVault());
      const made = client.vaults().find((v) => v.kind === "shared" && !before.has(v.id));
      if (made) return void renderSharing("Shared vault created. Add members below.", made.id);
    } catch (e) {
      err.set(explain(e));
    }
    done();
    draw();
  });

  show(
    header(
      h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back"),
    ),
    h(
      "section",
      { class: "card wide" },
      page === "you"
        ? h("div", {},
            h("h1", {}, "Your contact code"),
            notice ? h("p", { class: "notice" }, notice) : null,
            h("p", { class: "muted" }, "To join someone's shared vault, give them your contact code, then read them your fingerprint so they can check it."),
            h("h2", {}, "Your fingerprint"),
            myFp,
            h("h2", {}, "Your contact code"),
            myCode,
            h("div", { class: "row end" }, copyCode),
            err,
          )
        : h("div", {},
            h("h1", {}, vaultId ? vaultLabel(vaultOf(vaultId)) : "Shared vaults"),
            notice ? h("p", { class: "notice" }, notice) : null,
            vaultId
              ? null
              : h("p", { class: "muted" }, "A shared vault has its own key, encrypted on your device to each member's key. The server stores only those encrypted copies and cannot open the vault."),
            err,
            vaultsBox,
            vaultId ? null : h("div", { class: "row end" }, create),
          ),
    ),
  );
  // The first load redraws every vault card; until it is done, creating a vault
  // would show a card that this redraw then replaces, losing what was typed in it.
  const loading = busy(create, "Loading…");
  try {
    await guarded(() => client.reloadVaults());
    await guarded(refresh);
    myFp.textContent = (await client.myFingerprint()) ?? "";
    myCode.textContent = (await client.myContactCode()) ?? "";
  } catch (e) {
    err.set(explain(e));
  }
  draw();
  loading();
}
