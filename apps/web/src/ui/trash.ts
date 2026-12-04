// The trash (v0.29): deleted items stay here 30 days, then the server wipes them.
// Restoring or deleting for good needs write access to the item's vault.
import { ApiError, type ItemBody, itemKey, itemSummary, type VaultItem } from "@cap/core";
import { busy, errorBox, explain, h, show, subLine } from "./dom.ts";
import { client, items, trash } from "./state.ts";
import { guarded, refresh } from "./install.ts";
import { header, renderList } from "./screens.ts";
import { vaultLabel, vaultOf } from "./vaults.ts";
import { at } from "./router.ts";
import { navOn } from "./shell.ts";

/** Matches TRASH_MS on the server. */
const TRASH_DAYS = 30;
const day = (t: number) => new Date(t).toLocaleDateString();

/** The link under the item list; null while the trash is empty. */
export function trashLink() {
  if (!trash.size) return null;
  return h(
    "p",
    {},
    h("button", { type: "button", class: "link", "data-testid": "trash-open", onclick: () => renderTrash() }, "Trash"),
    " ",
    h("span", { class: "muted" }, `(${trash.size})`),
  );
}

export function renderTrash() {
  navOn("trash");
  at("/trash");
  const err = errorBox();
  const list = h("ul", { class: "items", "data-testid": "trash" });
  const writable = (it: VaultItem) => {
    const v = vaultOf(it.vault_id);
    return v.kind !== "emergency" && v.role !== "read";
  };
  const conflict = async (e: unknown) => {
    if (e instanceof ApiError && e.status === 409) {
      await guarded(refresh);
      draw();
      return err.set("This item was changed on another device. Try again.");
    }
    err.set(explain(e));
  };

  const empty = h("button", { type: "button", class: "danger", "data-testid": "trash-empty" }, "Empty trash");
  empty.addEventListener("click", async () => {
    const mine = [...trash.values()].filter(writable);
    if (!mine.length) return;
    if (!confirm(`Delete ${mine.length} item(s) in the trash for good? This cannot be undone.`)) return;
    const done = busy(empty, "Deleting…");
    err.set("");
    try {
      for (const it of mine) {
        const r = await guarded(() => client.deleteItem(it.id, it.revision, it.vault_id));
        if (r === undefined) return;
        trash.delete(itemKey(it));
      }
      await guarded(refresh);
    } catch (e) {
      await conflict(e);
    } finally {
      done();
      draw();
    }
  });

  const draw = () => {
    const rows = [...trash.values()].sort((a, b) => (b.trashed_at ?? 0) - (a.trashed_at ?? 0));
    empty.hidden = !rows.some(writable);
    if (!rows.length) {
      list.replaceChildren(h("li", { class: "muted" }, "The trash is empty."));
      return;
    }
    list.replaceChildren(
      ...rows.map((it) => {
        const b = it.body as ItemBody;
        const at = it.trashed_at ?? it.updated_at;
        const restore = h("button", { type: "button", "data-testid": "trash-restore" }, "Restore");
        const forget = h("button", { type: "button", class: "ghost danger", "data-testid": "trash-delete" }, "Delete for good");
        restore.addEventListener("click", async () => {
          const done = busy(restore, "Restoring…");
          err.set("");
          try {
            const r = await guarded(() => client.restoreItem(it.id, it.revision, it.body, it.vault_id));
            if (r === undefined) return;
            trash.delete(itemKey(it));
            await guarded(refresh);
            draw();
          } catch (e) {
            done();
            await conflict(e);
          }
        });
        forget.addEventListener("click", async () => {
          if (!confirm(`Delete “${b.title || "(untitled)"}” for good? This cannot be undone.`)) return;
          const done = busy(forget, "Deleting…");
          err.set("");
          try {
            const r = await guarded(() => client.deleteItem(it.id, it.revision, it.vault_id));
            if (r === undefined) return;
            trash.delete(itemKey(it));
            items.delete(itemKey(it));
            await guarded(refresh);
            draw();
          } catch (e) {
            done();
            await conflict(e);
          }
        });
        return h(
          "li",
          { class: "trash-row" },
          h(
            "div",
            {},
            h("span", { class: "title", translate: b.title ? "no" : false }, b.title || "(untitled)"),
            subLine([
              [itemSummary(b), true],
              [it.vault_id === client.personalVaultId ? "" : vaultLabel(vaultOf(it.vault_id)), false],
              [`deleted ${day(at)}`, false],
              [`removed for good on ${day(at + TRASH_DAYS * 24 * 3600_000)}`, false],
            ]),
          ),
          writable(it) ? h("div", { class: "row" }, restore, forget) : null,
        );
      }),
    );
  };

  show(
    header(h("button", { type: "button", class: "ghost", onclick: () => renderList() }, "Back")),
    h(
      "section",
      { class: "card wide" },
      h("h2", {}, "Trash"),
      h("p", { class: "muted" }, "Deleted items stay here for 30 days, then they are removed for good. They are not in your offline copy."),
      err,
      list,
      h("div", { class: "row end trash-foot" }, empty),
    ),
  );
  draw();
}
