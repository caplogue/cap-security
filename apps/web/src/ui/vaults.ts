// ---------- shared vaults and members (v0.8) ----------
// A member is added by the contact code they hand over. Before the vault key is
// sealed to the key in the code, both people compare the key's fingerprint:
// the owner reads it here, the member reads it from their own Sharing screen.
// A server that swapped the key would make the two numbers differ.

import { ApiError, type ContactPreview, MemberKeyChanged, PinNotSaved, UncheckedMembers, type VaultInfo, type VaultMember, type VaultRole } from "@cap/core";
import { busy, errorBox, explain, field, h, show } from "./dom.ts";
import { client, items } from "./state.ts";
import { load } from "./autolock.ts";
import { guarded, refresh, upgradeKeysQuietly } from "./install.ts";
import { header, matches, renderList } from "./screens.ts";
import { at, go } from "./router.ts";
import { navOn } from "./shell.ts";
import { copy } from "./pwcheck.ts";
import { qrSvg } from "./qr.ts";

import { OLD_KEY_NOTICE, contactError } from "./contact.ts";
import { borrowerLoans, ownerLoans } from "./loans.ts";

/**
 * 監査 T-60: runs a key rotation (removing a member or a service account). When some remaining
 * member's key was never checked, asks once whether to go on without checking it; a key that
 * changed since it was checked is never sent past (the error says so).
 */
export async function rotateChecked(run: (opts: { allowUnchecked?: boolean }) => Promise<void>): Promise<void> {
  try {
    await run({});
  } catch (e) {
    if (!(e instanceof UncheckedMembers)) throw e;
    const who = e.members.map((m) => m.email || m.accountId).join(", ");
    if (!confirm(`Nobody has checked the key of ${who} yet. The new vault key would be encrypted to the key the server lists for them now. Continue without checking?`)) throw e;
    await run({ allowUnchecked: true });
  }
}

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
  const myQr = h("div", { class: "qr-box", hidden: true, "data-testid": "my-contact-qr" });
  const showQr = h("button", { type: "button", class: "ghost", "aria-expanded": "false" }, "Show QR code");
  showQr.addEventListener("click", () => {
    const open = myQr.hidden;
    myQr.replaceChildren(open && myCode.textContent ? qrSvg(myCode.textContent, 200, "QR code of your contact code") : "");
    myQr.hidden = !open;
    showQr.setAttribute("aria-expanded", String(open));
    showQr.textContent = open ? "Hide QR code" : "Show QR code";
  });
  const create = h("button", { type: "button", class: "primary" }, "Create a shared vault");

  // 監査 T-60: the listed key against the key an owner checked (the vault's roster)
  const checkTag = (m: VaultMember, all: VaultMember[]) => {
    if (m.check === "self") return null;
    if (m.check === "changed") return h("span", { class: "tag leak", "data-testid": "member-check-changed" }, "⚠ Key changed since it was checked");
    if (m.check === "unchecked") return h("span", { class: "tag", "data-testid": "member-check-unchecked" }, "Key not checked");
    const when = new Date((m.checked_at ?? 0) * 1000).toLocaleDateString();
    const who = all.find((x) => x.account_id === m.checked_by)?.email;
    const text = m.checked_by === client.accountId ? `✔ Checked by you on ${when}` : who ? `✔ Checked by ${who} on ${when}` : `✔ Checked by a former member on ${when}`;
    return h("span", { class: "tag ok", "data-testid": "member-check-checked" }, text);
  };

  /** Owner: compare a member's fingerprint again and pin the key shown (members from before the roster, or a key that changed). */
  const recheck = (v: VaultInfo, m: VaultMember, reload: () => Promise<void>) => {
    const open = h("button", { type: "button", class: m.check === "changed" ? "danger" : "ghost" }, "Compare fingerprint");
    const box = h("div", { hidden: true, class: "confirm-fp", "data-testid": "recheck" });
    open.addEventListener("click", () => {
      const ok = h("input", { type: "checkbox", name: "recheck-ok" });
      const save = h("button", { type: "button", class: "primary", disabled: true }, "Confirm key");
      ok.addEventListener("change", () => (save.disabled = !ok.checked));
      save.addEventListener("click", async () => {
        err.set("");
        const done = busy(save, "Saving…");
        try {
          await guarded(() => client.confirmVaultMember(v.id, m.account_id, m.public_key, m.public_key_v2));
        } catch (e) {
          done();
          return err.set(explain(e));
        }
        await reload();
      });
      box.replaceChildren(
        h(
          "p",
          {},
          m.check === "changed"
            ? `The server now lists another key for ${m.email} than the one that was checked. If they did not reset their account, someone may be trying to read this vault. Its fingerprint is:`
            : `Nobody has checked ${m.email}'s key in this vault yet. Its fingerprint is:`,
        ),
        h("code", { class: "recovery", "data-testid": "recheck-fingerprint" }, m.fingerprint),
        h(
          "p",
          { class: "muted" },
          `Ask ${m.email} to read the fingerprint on their own Sharing screen — in person, by phone or by video, not by a message sent through this server. Confirm only if every digit matches.`,
        ),
        h("label", { class: "check" }, ok, h("span", {}, `${m.email} read me the same fingerprint`)),
        h("div", { class: "row end" }, save),
      );
      box.hidden = false;
      open.hidden = true;
    });
    return { open, box };
  };

  const memberRow = (v: VaultInfo, m: VaultMember, reload: () => Promise<void>, all: VaultMember[] = []) => {
    const me = m.account_id === client.accountId;
    const owner = v.role === "owner";
    const roleSel = h(
      "select",
      { "aria-label": `Role of ${m.email}` },
      ...(["owner", "write", "read"] as const).map((r) => h("option", { value: r, selected: r === m.role }, ROLE_LABEL[r])),
    );
    roleSel.addEventListener("change", async () => {
      err.set("");
      // #3375 (H-8): ask before the role changes, and show that it is being changed
      const to = roleSel.value as VaultRole;
      const ask = me
        ? `Change your own role to "${ROLE_LABEL[to]}"? You may no longer be able to manage the members of this vault.`
        : `Change the role of ${m.email} to "${ROLE_LABEL[to]}"?`;
      if (!confirm(ask)) {
        roleSel.value = m.role;
        return;
      }
      roleSel.disabled = true;
      const note = h("span", { class: "sub", role: "status", "data-testid": "role-saving" }, "Changing the role…");
      roleSel.after(note);
      try {
        await guarded(() => client.setVaultMemberRole(v.id, m.account_id, to));
        await guarded(() => client.reloadVaults());
      } catch (e) {
        err.set(e instanceof ApiError && e.status === 409 ? "A shared vault needs at least one owner." : explain(e));
      }
      roleSel.disabled = false;
      note.remove();
      await reload();
    });
    const remove = h("button", { type: "button", class: "danger" }, "Remove");
    remove.addEventListener("click", async () => {
      if (!confirm(`Remove ${m.email} from this vault? A new vault key is made and every item key is re-encrypted on this device, so ${m.email} cannot open anything written from now on. They may still remember what they already saw: change those passwords if that matters.`)) return;
      err.set("");
      const done = busy(remove, "Re-encrypting…");
      try {
        await guarded(() => rotateChecked((o) => client.removeVaultMember(v.id, m.account_id, o)));
      } catch (e) {
        done();
        err.set(explain(e));
        // refused before anything was sent: keep the reason on screen
        if (e instanceof MemberKeyChanged || e instanceof UncheckedMembers) return;
      }
      await reload();
    });
    const rc = owner && !me && m.check !== "checked" ? recheck(v, m, reload) : null;
    return h(
      "li",
      { class: rc ? "pk wrap" : "pk", "data-member": m.account_id },
      h(
        "span",
        { class: "dev" },
        h("strong", {}, h("span", { translate: "no" }, m.email), me ? " (you)" : ""),
        h("span", { class: "tag" }, ROLE_LABEL[m.role]),
        h("span", { class: "sub fp" }, `Fingerprint ${m.fingerprint}`),
        checkTag(m, all),
        // #1763: no post-quantum key listed yet (an app from before it)
        m.fingerprint_version === 1 && !me ? h("span", { class: "tag", "data-testid": "member-old-key", title: OLD_KEY_NOTICE }, "Old key") : null,
      ),
      owner && !me ? h("span", { class: "row end" }, rc ? rc.open : null, roleSel, remove) : owner ? h("span", { class: "row end" }, roleSel) : null,
      rc ? rc.box : null,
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
      const done = busy(check, "Checking…"); // #3375 (H-9)
      try {
        preview = (await guarded(() => client.previewContact(checked))) ?? null;
        done();
      } catch (e) {
        done();
        return err.set(contactError(e, (x) => (x instanceof Error && /contact code/.test(x.message) ? "That is not a valid contact code." : explain(x))));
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
          await guarded(() => client.addVaultMember(v.id, checked, role.value as VaultRole, { how: "code+voice" }));
          code.value = "";
          confirmBox.hidden = true;
        } catch (e) {
          done();
          if (e instanceof PinNotSaved) {
            await reload();
            return err.set(`${p.email} was added, but the checked key could not be saved. Use "Compare fingerprint" in the member list to try again.`);
          }
          return err.set(e instanceof ApiError && e.status === 409 && e.body.code !== "v1_off" ? `${p.email} is already a member.` : contactError(e, explain));
        }
        await reload();
      });
      confirmBox.replaceChildren(
        p.version === 1 ? h("p", { class: "notice", "data-testid": "old-key-notice" }, OLD_KEY_NOTICE) : "",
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
    const warn = h("div", { "data-testid": "roster-notice" });
    // #1811 (PQ_SHARING.md §3.5 phase 2): members with a checked post-quantum key that still hold a v1 seal
    const upgrade = h("div", { "data-testid": "vault-upgrade", hidden: true });
    const count = [...items.values()].filter((it) => it.vault_id === v.id).length;
    const reload = async () => {
      await guarded(refresh);
      await renderSharing("", v.id);
    };
    const load = async () => {
      try {
        const ms = await guarded(() => client.vaultMembers(v.id));
        if (!ms) return;
        list.replaceChildren(...ms.map((m) => memberRow(v, m, reload, ms)));
        const changed = ms.filter((m) => m.check === "changed");
        const unchecked = ms.filter((m) => m.check === "unchecked");
        warn.replaceChildren(
          changed.length
            ? h(
                "p",
                { class: "error", role: "alert" },
                `⚠ The key of ${changed.map((m) => m.email).join(", ")} changed since it was checked. Do not remove members or add secrets until the fingerprint was compared again.`,
              )
            : "",
          v.role === "owner" && unchecked.length
            ? h("p", { class: "notice" }, "Compare each member's fingerprint once more and confirm it. From then on every member's device notices if the server ever changes their key.")
            : "",
        );
        if (v.role === "owner" && !changed.length && (await guarded(() => client.vaultUpgradePending(v.id)))) {
          const go2 = h("button", { type: "button", class: "primary" }, "Re-protect with the new keys");
          go2.addEventListener("click", async () => {
            err.set("");
            const done = busy(go2, "Re-encrypting…");
            try {
              await guarded(() =>
                rotateChecked(async (o) => {
                  await client.upgradeVault(v.id, o);
                }),
              );
            } catch (e) {
              done();
              return err.set(explain(e));
            }
            await reload();
          });
          upgrade.replaceChildren(
            h(
              "p",
              { class: "notice" },
              "Some members now have a post-quantum key. Re-protect this vault: a new vault key is made and sealed to those keys, so opening what is written from now on takes breaking both the current method and the post-quantum method. Items written before stay under the old key.",
            ),
            h("div", { class: "row end" }, go2),
          );
          upgrade.hidden = false;
        }
      } catch (e) {
        err.set(explain(e));
      }
    };
    void load();
    box.append(
      h("p", { class: "muted" }, `You: ${ROLE_LABEL[v.role]} · ${count} item${count === 1 ? "" : "s"}`),
      h("h2", {}, "Members"),
      warn,
      upgrade,
      list,
      v.role === "owner" ? addForm(v, reload) : "",
      // #3113: lending this vault (cloud edition, Business; hidden otherwise)
      v.role === "owner" ? ownerLoans(v.id) : "",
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
    // #3113: vaults the company lends (cloud edition, Business; hidden otherwise)
    vaultsBox.append(borrowerLoans());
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
            h("div", { class: "row end" }, showQr, copyCode),
            myQr,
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
    // #1811: this account's own post-quantum key into the rosters (also done after unlock)
    await upgradeKeysQuietly();
    await guarded(refresh);
    myFp.textContent = (await client.myFingerprint()) ?? "";
    myCode.textContent = (await client.myContactCode()) ?? "";
  } catch (e) {
    err.set(explain(e));
  }
  draw();
  loading();
}
