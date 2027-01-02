// ---------- attachments (encrypted on this device; v0.13) ----------

import { at, replaceAt } from "./router.ts";
import { navOn } from "./shell.ts";
import { ApiError, type AttachmentRef, canGenerateSshKey, cardExpiryError, describeSshPrivateKey, generateSshKey, looksLikePrivateKey, parseSshPublicKey, sshFingerprint, generatePassword, ITEM_KINDS, type ItemBody, itemKey, type ItemKind, itemKind, KIND_FIELDS, luhnValid, newId, parseEnvText, parseTotp, passwordHistory, type PlanInfo, cleanFolder, folderNames, folderOf, totpUri, type VaultItem, withoutPasswordHistory, withPasswordHistory, siteOf, passkeyView, withoutPasskey } from "@cap/core";
import { GENERATE_LENGTH } from "../config.ts";
import { busy, download, errorBox, explain, field, h, isMasked, NO_FILL, secretInput, setMasked, show } from "./dom.ts";
import { client, items, state } from "./state.ts";
import { guarded, refresh } from "./install.ts";
import { header, renderList } from "./screens.ts";
import { copy } from "./pwcheck.ts";
import { qrFromImage, totpLive } from "./totp.ts";
import { vaultLabel, vaultOf } from "./vaults.ts";
import { edition } from "../edition.ts";
import { generateAlias } from "./aliases.ts";
import { saveDraft, takeDraft } from "./draft.ts";
import { go } from "./router.ts";

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);

/**
 * The attachment list of the item editor. Files are encrypted and uploaded
 * when added; the item body (which holds each file's key and name) is saved
 * with the item. Files removed here are deleted on the server after the save.
 */
function attachmentsEditor(
  initial: AttachmentRef[],
  itemId: string,
  vaultOfItem: () => string,
  onFirstUpload: () => void,
  err: { set(msg: string): void },
  readOnly = false,
) {
  let refs = [...initial];
  const removed: string[] = [];
  const list = h("ul", { class: "items", "data-testid": "attachments" });
  const usage = h("p", { class: "muted", "data-testid": "attach-usage" });
  const file = h("input", { type: "file", name: "attachment", class: "visually-hidden", tabindex: "-1" });
  const add = h("button", { type: "button", class: "ghost" }, "Add file");
  add.addEventListener("click", () => file.click());
  // ASVS V5.4.3 / docs/DESIGN.md "File policy": the server cannot scan encrypted files, so say so where others can add them
  const sharedNote = h(
    "p",
    { class: "muted", "data-testid": "attach-shared-note", hidden: true },
    "Files shared with you are not scanned for viruses (they are encrypted on the device that added them). Open them only if you trust who added them.",
  );
  const sharedCheck = () => {
    sharedNote.hidden = vaultOfItem() === client.personalVaultId;
  };
  queueMicrotask(sharedCheck); // the caller's vault picker is made after this editor
  const box = h("div", { class: "section", "data-testid": "attach-box" }, h("h2", {}, "Attachments"), sharedNote, usage, list, readOnly ? null : h("div", { class: "row" }, add), readOnly ? null : file);
  let info: PlanInfo | null = null;

  const draw = () => {
    list.replaceChildren(
      ...refs.map((r) => {
        const dl = h("button", { type: "button", class: "ghost" }, "Download");
        dl.addEventListener("click", async () => {
          err.set("");
          const done = busy(dl, "Decrypting…");
          try {
            const data = await client.downloadAttachment(r, vaultOfItem());
            await download(new Blob([data as BlobPart], { type: r.type || "application/octet-stream" }), r.name, "attachment");
          } catch (e) {
            err.set(explain(e));
          } finally {
            done();
          }
        });
        const rm = h("button", { type: "button", class: "danger" }, "Remove");
        rm.addEventListener("click", () => {
          if (!confirm(`Remove “${r.name}” from this item? It is deleted when you save.`)) return;
          refs = refs.filter((x) => x.id !== r.id);
          removed.push(r.id);
          draw();
        });
        // offline: files cannot be downloaded or removed (both need the server)
        return h("li", { class: "pk" }, h("span", {}, h("strong", { translate: "no" }, r.name), h("span", { class: "muted" }, ` · ${fmtSize(r.size)}`)), client.isOffline ? null : h("span", { class: "btns" }, dl, readOnly ? null : rm));
      }),
    );
    if (!refs.length) list.append(h("li", { class: "muted pk" }, "No files."));
    const a = info?.attachments;
    if (info?.cloud && a && a.included !== null) {
      usage.textContent =
        info.limits.attachments === 0
          ? ""
          : `${a.count} of ${a.included} files in use.`;
    } else usage.textContent = "Files are encrypted on this device before upload.";
  };

  const upload = async (f: File, acceptCharge: boolean): Promise<void> => {
    const data = new Uint8Array(await f.arrayBuffer());
    try {
      const ref = await client.uploadAttachment(itemId, data, f.name, f.type || undefined, vaultOfItem(), { acceptCharge });
      refs.push(ref);
      onFirstUpload();
      if (info?.attachments) info.attachments.count++;
      draw();
    } catch (e) {
      if (e instanceof ApiError && e.status === 402) {
        const r = edition.attachRefused(e, info, acceptCharge);
        return r === "retry" ? upload(f, true) : err.set(r);
      }
      if (e instanceof ApiError && e.status === 413) return err.set("This file is too large to attach.");
      throw e;
    }
  };
  file.addEventListener("change", async () => {
    const f = file.files?.[0];
    file.value = "";
    if (!f) return;
    err.set("");
    const done = busy(add, "Encrypting…");
    try {
      await upload(f, false);
    } catch (e) {
      err.set(explain(e));
    } finally {
      done();
    }
  });

  draw();
  // A plan without files (a free account where plans are sold): no attachments section at all,
  // unless the item already holds files (they stay readable). The last plan seen decides until
  // the server answers, so nothing paid flashes up.
  if (!state.can.files) {
    add.hidden = true;
    box.hidden = !refs.length;
  }
  // the offline copy has no network: no new files
  if (client.isOffline) {
    add.hidden = true;
    box.hidden = !refs.length;
  }
  if (!client.isOffline) void client
    .planInfo()
    .then((p) => {
      info = p;
      // The server has no file storage: no attachments at all.
      // A plan without files: the same, and nothing is offered in its place.
      const none = !p.attachments || (p.cloud && p.limits.attachments === 0);
      box.hidden = none && !refs.length;
      add.hidden = none;
      draw();
    })
    .catch(() => {});

  return {
    el: box,
    refs: () => refs,
    /** the vault picker changed (a new item): show or hide the note on shared files */
    vaultChanged: sharedCheck,
    /** after the item is saved: delete what was removed */
    async flush(vaultId: string) {
      if (client.isOffline) return;
      for (const id of removed.splice(0)) await client.deleteAttachment(id, vaultId).catch(() => {});
    },
  };
}

export function renderEdit(it: VaultItem | null, newKind: ItemKind = "login", keepTitle = "") {
  // A new item left for the alias settings comes back with what was typed (title and website only).
  const draft = !it ? takeDraft() : null;
  const b = (it?.body ?? { title: draft?.title || keepTitle, ...(draft?.url ? { url: draft.url } : {}) }) as ItemBody;
  // A new item picks its kind first; an existing one keeps it (v0.16, core kinds.ts).
  const kind: ItemKind = it ? itemKind(b) : newKind;
  navOn("items");
  if (it) at(`/items/${it.id}`);
  else if (location.pathname === "/items/new") replaceAt(`/items/new?kind=${kind}`);
  else at(`/items/new?kind=${kind}`);
  const kindSel = it
    ? null
    : h("select", { name: "kind", onchange: () => renderEdit(null, kindSel!.value as ItemKind, title.value) }, ...ITEM_KINDS.map((k) => h("option", { value: k.value, selected: k.value === kind }, k.label)));
  /** inputs of the kind's own fields (card, address, SSH key), keyed by body field */
  const kindInputs = new Map<string, HTMLInputElement | HTMLTextAreaElement>();
  const kindFields = KIND_FIELDS[kind].map((f) => {
    const value = typeof b[f.key] === "string" ? (b[f.key] as string) : "";
    if (f.multiline) {
      // a key file: hidden until asked for when it already holds something
      // a key is data, not words: never translated (its example placeholder included)
      const area = h("textarea", { name: f.key, rows: "6", spellcheck: "false", autocomplete: "off", translate: "no", class: "mono", ...(f.placeholder ? { placeholder: f.placeholder } : {}) }) as HTMLTextAreaElement;
      area.value = value;
      kindInputs.set(f.key, area);
      const masked = h("p", { class: "muted" }, "Hidden. Choose Show to see or change it.");
      const setHidden = (on: boolean) => {
        area.hidden = on;
        masked.hidden = !on;
        showBtn.textContent = on ? "Show" : "Hide";
      };
      const showBtn = h("button", { type: "button", class: "ghost" }, "Show");
      showBtn.addEventListener("click", () => setHidden(!area.hidden));
      const copyBtn = h("button", { type: "button", class: "ghost" }, "Copy");
      copyBtn.addEventListener("click", () => void copy(area.value, copyBtn));
      setHidden(!!value && !!f.secret);
      return field(f.label, h("div", { class: "grow" }, area, masked), h("span", { class: "btns" }, showBtn, copyBtn));
    }
    const attrs: Record<string, string> = {
      name: f.key,
      spellcheck: "false",
      ...(kind === "ssh" ? { translate: "no" } : {}),
      ...(f.inputmode ? { inputmode: f.inputmode } : {}),
      ...(f.placeholder ? { placeholder: f.placeholder } : {}),
      value,
    };
    // the item's own data: never offer the browser's or a password manager's saved values here
    const input = f.secret ? secretInput(attrs) : (h("input", { type: "text", ...attrs, ...NO_FILL }) as HTMLInputElement);
    kindInputs.set(f.key, input);
    if (!f.secret) {
      if (f.key !== "ssh_public_key") return field(f.label, input);
      const copyPub = h("button", { type: "button", class: "ghost" }, "Copy");
      copyPub.addEventListener("click", () => void copy(input.value, copyPub));
      return field(f.label, input, h("span", { class: "btns" }, copyPub));
    }
    const showBtn = h("button", { type: "button", class: "ghost" }, "Show");
    showBtn.addEventListener("click", () => {
      setMasked(input, !isMasked(input));
      showBtn.textContent = isMasked(input) ? "Show" : "Hide";
    });
    const copyBtn = h("button", { type: "button", class: "ghost" }, "Copy");
    copyBtn.addEventListener("click", () => void copy(input.value.replace(/[\s-]/g, ""), copyBtn));
    return field(f.label, input, h("span", { class: "btns" }, showBtn, copyBtn));
  });
  // SSH key (v0.20): the public key and fingerprint follow the private key; a new item can make an Ed25519 key here
  const err = errorBox();
  const sshTools = kind === "ssh" ? sshKeyTools(kindInputs, () => title.value.trim(), () => err.set("")) : null;
  const itemId = it?.id ?? newId();
  const title = h("input", { type: "text", name: "title", ...NO_FILL, required: true, value: b.title ?? "", autofocus: !it });
  // v0.32: one folder per item; the list offers the names already in use
  const folderIn = h("input", { type: "text", name: "folder", list: "folder-names", maxlength: "100", ...NO_FILL, placeholder: "No folder", value: folderOf(b) });
  const folderList = h("datalist", { id: "folder-names" }, ...folderNames([...items.values()].map((x) => x.body as ItemBody)).map((n) => h("option", { value: n })));
  const user = h("input", { type: "text", name: "username", ...NO_FILL, value: b.username ?? "" });
  const pw = secretInput({ name: "item-password", value: b.password ?? "" });
  // The email to sign up with: a new alias for this site (only while the item has none).
  let alias: { address: string; nonce: string | null } | null = null;
  const genMail = h("button", { type: "button", class: "ghost", "data-testid": "alias-generate" }, "Generate email");
  // Aliases are a paid feature where plans are sold: a plan without them shows no button.
  genMail.hidden = !!b.alias || !state.can.aliases;
  genMail.addEventListener("click", async () => {
    err.set("");
    const raw = url.value.trim();
    const site = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : raw ? `https://${raw}` : "";
    if (!siteOf(site)) {
      url.focus();
      return err.set("Enter the website first.");
    }
    const done = busy(genMail, "Generating…");
    try {
      const r = await generateAlias(site);
      done();
      if (r === "setup") return aliasSetupDialog(() => {
        if (!it) saveDraft({ title: title.value, url: url.value });
      });
      if (!r) return;
      alias = r;
      user.value = r.address;
      if (!raw.includes("://")) url.value = site;
      genMail.hidden = true;
    } catch (e) {
      done();
      err.set(explain(e));
    }
  });
  // text, not url: an imported entry may hold "example.com" or an app id, and the browser would refuse to save it
  const url = h("input", { type: "text", name: "url", inputmode: "url", autocapitalize: "off", spellcheck: "false", placeholder: "https://", ...NO_FILL, value: b.url ?? "" });
  const notes = h("textarea", { name: "notes", rows: "4" });
  notes.value = b.notes ?? "";
  const totpIn = secretInput({ name: "totp", placeholder: "otpauth://totp/… or the setup key", value: typeof b.totp === "string" ? b.totp : "" });
  const live = totpLive(() => totpIn.value);
  totpIn.addEventListener("input", live.update);
  const qrFile = h("input", { type: "file", accept: "image/*", name: "totp-qr", class: "visually-hidden", tabindex: "-1" });
  const qrBtn = h("button", { type: "button", class: "ghost" }, "From QR image");
  qrBtn.addEventListener("click", () => qrFile.click());
  qrFile.addEventListener("change", async () => {
    const f = qrFile.files?.[0];
    qrFile.value = "";
    if (!f) return;
    err.set("");
    try {
      const text = await qrFromImage(f);
      totpIn.value = totpUri(parseTotp(text));
      live.update();
    } catch (e2) {
      err.set(e2 instanceof Error ? e2.message : String(e2));
    }
  });
  const totpShow = h("button", { type: "button", class: "ghost" }, "Show");
  totpShow.addEventListener("click", () => {
    setMasked(totpIn, !isMasked(totpIn));
    totpShow.textContent = isMasked(totpIn) ? "Show" : "Hide";
  });
  const readOnly = !!it && client.vaults().find((v) => v.id === it.vault_id)?.role === "read";
  const aiNever = h("input", { type: "checkbox", name: "ai-never", checked: b.ai === "never" });
  const files = attachmentsEditor(
    Array.isArray(b.attachments) ? (b.attachments as AttachmentRef[]) : [],
    itemId,
    () => it?.vault_id ?? (vaultSel?.value || client.personalVaultId!),
    () => {
      // the files are tied to the vault chosen now
      if (vaultSel) vaultSel.disabled = true;
    },
    { set: (m: string) => err.set(m) },
    readOnly,
  );
  // A new item can go into any vault this account may write to; an existing one stays where it is.
  const writable = client.vaults().filter((v) => v.kind !== "emergency" && v.role !== "read");
  const vaultSel =
    !it && writable.length > 1
      ? h("select", { name: "vault" }, ...writable.map((v) => h("option", { value: v.id }, vaultLabel(v))))
      : null;
  vaultSel?.addEventListener("change", () => files.vaultChanged());

  const toggle = h("button", { type: "button", class: "ghost" }, "Show");
  toggle.addEventListener("click", () => {
    setMasked(pw, !isMasked(pw));
    toggle.textContent = isMasked(pw) ? "Show" : "Hide";
  });
  const gen = h("button", { type: "button", class: "ghost" }, "Generate");
  gen.addEventListener("click", () => {
    pw.value = generatePassword({ length: GENERATE_LENGTH });
    setMasked(pw, false);
    toggle.textContent = "Hide";
  });
  const cp = h("button", { type: "button", class: "ghost" }, "Copy");
  cp.addEventListener("click", () => void copy(pw.value, cp));
  const hist = historyBox(b, pw);

  const save = h("button", { type: "submit", class: "primary" }, "Save");
  // the revision a save goes on top of: the opened one, or the newer one after a conflict (#3374)
  let baseRev = it?.revision ?? 0;
  const conflict = h("button", { type: "button", class: "ghost", hidden: true, "data-testid": "open-latest" }, "Open the latest version") as HTMLButtonElement;
  conflict.addEventListener("click", () => {
    const latest = it ? items.get(itemKey(it)) : undefined;
    if (latest) renderEdit(latest);
  });
  const del = it ? h("button", { type: "button", class: "danger" }, "Delete") : null;
  del?.addEventListener("click", async () => {
    // v0.29: online, a delete goes to the trash (30 days); an offline copy has no trash
    const offline = client.isOffline;
    // #1665: an item holding a site passkey: sign-in to that site may depend on it
    if (passkeyView(b) && !confirm(PASSKEY_WARNING)) return;
    if (!confirm(offline ? `Delete “${b.title}”? This cannot be undone.` : `Move “${b.title}” to the trash? You can restore it for 30 days.`)) return;
    const done = busy(del, "Deleting…");
    try {
      const r = await guarded(() => client.trashItem(it!.id, it!.revision, it!.body, it!.vault_id));
      if (r === undefined) return;
      items.delete(itemKey(it!));
      await guarded(refresh);
      renderList();
    } catch (e) {
      done();
      if (e instanceof ApiError && e.status === 409) {
        await guarded(refresh);
        return err.set("This item was changed on another device. Reopen it and try again.");
      }
      err.set(explain(e));
    }
  });

  const form = h(
    "form",
    {
      class: "card wide",
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        const body: ItemBody = { ...b, title: title.value.trim() };
        if (alias && kind === "login") {
          body.alias = alias.address;
          if (alias.nonce) body.alias_nonce = alias.nonce;
        }
        if (kind === "login") delete body.kind;
        else body.kind = kind;
        for (const [k, v] of [
          ["username", kind === "login" ? user.value : ""],
          ["password", kind === "login" ? pw.value : ""],
          ["url", kind === "login" ? url.value.trim() : ""],
          ["notes", notes.value],
        ] as const) {
          if (v) body[k] = v;
          else delete body[k];
        }
        for (const [k, input] of kindInputs) {
          const v = input.value.trim();
          if (v) body[k] = v;
          else delete body[k];
        }
        if (kind === "ssh") {
          const msg = await sshCheck(body);
          if (msg) return err.set(msg);
        }
        if (kind === "env" && typeof body.env_vars === "string") {
          try {
            parseEnvText(body.env_vars);
          } catch (e) {
            return err.set(`Variables (.env): ${(e as Error).message}`);
          }
        }
        if (kind === "card") {
          const num = typeof body.card_number === "string" ? body.card_number : "";
          if (num && !luhnValid(num)) return err.set("Card number: the digits do not add up. Check it and try again.");
          const exp = cardExpiryError(typeof body.card_expiry === "string" ? body.card_expiry : "");
          if (exp) return err.set(`Expiry: ${exp}`);
        }
        const totpRaw = kind === "login" ? totpIn.value.trim() : "";
        if (totpRaw) {
          try {
            const spec = parseTotp(totpRaw);
            body.totp = /^otpauth:/i.test(totpRaw) ? totpRaw : totpUri(spec);
          } catch (e3) {
            return err.set(`Two-step code: ${e3 instanceof Error ? e3.message : String(e3)}`);
          }
        } else delete body.totp;
        if (aiNever.checked) body.ai = "never";
        else delete body.ai;
        const refs = files.refs();
        if (refs.length) body.attachments = refs;
        else delete body.attachments;
        if (!body.title) return err.set("Give the item a title.");
        const folder = cleanFolder(folderIn.value);
        if (folder) body.folder = folder;
        else delete body.folder;
        // v0.30: the old password goes to the history (only the web editor changes passwords in place)
        const kept = withPasswordHistory(it?.body, body);
        const final = hist.cleared() ? withoutPasswordHistory(kept) : kept;
        for (const k of Object.keys(body)) delete body[k];
        Object.assign(body, final);
        const id = itemId;
        const vaultId = it?.vault_id ?? (vaultSel?.value || client.personalVaultId!);
        const done = busy(save, "Saving…");
        try {
          const rev = await guarded(() => client.putItem(id, baseRev, body, vaultId));
          if (rev === undefined) return;
          const saved: VaultItem = { vault_id: vaultId, id, revision: rev, deleted: false, updated_at: Date.now(), body };
          items.set(itemKey(saved), saved);
          await files.flush(vaultId);
          await guarded(refresh);
          renderList();
        } catch (e2) {
          done();
          if (e2 instanceof ApiError && e2.status === 409) {
            // #3374 (点検 H-7): the typed fields stay as they are. The next Save writes them over the newer version.
            await guarded(refresh);
            const latest = it ? items.get(itemKey(it)) : undefined;
            if (latest) baseRev = latest.revision;
            conflict.hidden = !latest;
            return err.set(latest
              ? "This item was changed on another device. Your edit is still here and was not saved. Press Save again to keep your version, or open the latest version instead."
              : "This item was changed on another device. Your edit was not saved; reopen the item to see the latest version.");
          }
          err.set(explain(e2));
        }
      },
    },
    h("h1", {}, readOnly ? "Item (read only)" : it ? "Edit item" : "New item"),
    readOnly ? h("p", { class: "notice", "data-testid": "read-only-note" }, "You can read and copy this item, but not change it: your role in this shared vault is read only.") : null,
    vaultSel ? field("Vault", vaultSel) : null,
    it && it.vault_id !== client.personalVaultId ? h("p", { class: "muted" }, `In ${vaultLabel(vaultOf(it.vault_id))}${readOnly ? " — read only" : ""}`) : null,
    kindSel ? field("Type", kindSel) : null,
    field("Title", title),
    field("Folder", folderIn, folderList),
    ...(kind === "login"
      ? [
          field("Username", user, h("span", { class: "btns" }, genMail)),
          field("Password", pw, h("span", { class: "btns" }, toggle, gen, cp)),
          hist.el,
          field("Website", url),
          field("Two-step code (TOTP)", totpIn, h("span", { class: "btns" }, totpShow, qrBtn)),
          qrFile,
          live.el,
        ]
      : [sshTools, ...kindFields]),
    field(kind === "note" ? "Note" : "Notes", notes),
    files.el,
    it ? passkeyBox(it, readOnly, err) : null,
    it && !client.isOffline ? versionsBox(it, readOnly, err) : null,
    h("label", { class: "check" }, aiNever, h("span", {}, "Never show this item to AI assistants")),
    err,
    h(
      "div",
      { class: "row end" },
      readOnly ? null : del,
      conflict,
      h("button", { type: "button", class: "ghost", onclick: () => renderList() }, readOnly ? "Close" : "Cancel"),
      readOnly ? null : save,
    ),
  );
  // #3374 (点検 H-7): a read-only member gets no field to type in (the server refuses the save anyway)
  if (readOnly) {
    for (const el of form.querySelectorAll<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>("input, textarea, select")) {
      if (el instanceof HTMLSelectElement || (el instanceof HTMLInputElement && (el.type === "checkbox" || el.type === "file"))) el.disabled = true;
      else el.readOnly = true;
      el.setAttribute("aria-readonly", "true");
    }
    for (const btn of [gen, genMail, qrBtn]) btn.hidden = true;
  }
  show(
    header(
    ),
    form,
  );
}

/** Shown when Generate is pressed before the settings an alias needs are done. */

function aliasSetupDialog(beforeLeave: () => void) {
  const dlg = h("dialog", { class: "card", "data-testid": "alias-setup" },
    h("h2", {}, "Set up email aliases first"),
    h("p", {}, "Finish the alias settings to generate an address."),
    h("div", { class: "row end" },
      h("button", { type: "button", class: "ghost", onclick: () => dlg.close() }, "Close"),
      h("button", { type: "button", class: "primary", onclick: () => {
        dlg.close();
        beforeLeave();
        go(`/aliases/settings?next=${encodeURIComponent(location.pathname + location.search)}`);
      } }, "Open settings"),
    ),
  ) as HTMLDialogElement;
  dlg.addEventListener("close", () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
}

/** The generate button and the private → public/fingerprint follow-up of an SSH key item. */
function sshKeyTools(inputs: Map<string, HTMLInputElement | HTMLTextAreaElement>, comment: () => string, clearError: () => void): HTMLElement {
  const priv = inputs.get("ssh_private_key")!;
  const pub = inputs.get("ssh_public_key")!;
  const fp = inputs.get("ssh_fingerprint")!;
  const note = h("p", { class: "muted", role: "status" });
  const fill = async () => {
    note.textContent = "";
    const text = priv.value.trim();
    if (!text) return;
    try {
      const d = await describeSshPrivateKey(text);
      pub.value = d.publicKey;
      fp.value = d.fingerprint;
    } catch (e) {
      note.textContent = `Private key: ${e instanceof Error ? e.message : String(e)}`;
    }
  };
  priv.addEventListener("change", () => void fill());
  const gen = h("button", { type: "button", class: "ghost", hidden: true }, "Generate a new Ed25519 key");
  void canGenerateSshKey().then((ok) => (gen.hidden = !ok));
  gen.addEventListener("click", async () => {
    if (priv.value.trim() && !confirm("Replace the private key in this item with a new one? The old key is lost unless you saved it elsewhere.")) return;
    const k = await generateSshKey(comment() || "cap-security");
    priv.value = k.privateKey;
    pub.value = k.publicKey;
    fp.value = k.fingerprint;
    clearError(); // a complaint about the key that was there before no longer applies
    note.textContent = "A new key is ready. Save the item, then add the public key to the server or the service (for example GitHub → Settings → SSH keys).";
  });
  return h("div", { class: "row" }, gen, note);
}

/** null when the SSH fields agree, else a message. Fills the fingerprint from the public key when missing. */
async function sshCheck(body: ItemBody): Promise<string | null> {
  const priv = typeof body.ssh_private_key === "string" ? body.ssh_private_key : "";
  const pubLine = typeof body.ssh_public_key === "string" ? body.ssh_public_key : "";
  if (priv) {
    if (!looksLikePrivateKey(priv)) return "Private key: paste the whole file, from -----BEGIN to -----END.";
    try {
      const d = await describeSshPrivateKey(priv);
      // the vault keeps the file as it was pasted; the public key and fingerprint follow it
      body.ssh_public_key = d.publicKey;
      body.ssh_fingerprint = d.fingerprint;
      return null;
    } catch (e) {
      return `Private key: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  if (pubLine) {
    try {
      body.ssh_fingerprint = await sshFingerprint(parseSshPublicKey(pubLine).blob);
    } catch (e) {
      return `Public key: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  return null;
}

/**
 * v0.30: the password history under the password field. "Use" puts an old
 * password back in the field (saving then moves the current one to the history);
 * "Clear history" takes effect when the item is saved.
 */
/**
 * 監査 T-09: the item's earlier versions (the server keeps 10 for 30 days, as ciphertext). Loaded when
 * opened; "Restore this version" writes that body as the newest version, so nothing is lost by it.
 */
const PASSKEY_WARNING = "Before you delete it, make sure you can sign in to this site another way (a password or another passkey).";

/**
 * #1665: the site passkey kept in this item (the extension made it): site, user and dates. The private key,
 * the credential id and the user handle never reach the page (core passkeyView leaves them out).
 * "Remove passkey only" keeps the item and its password.
 */
function passkeyBox(it: VaultItem, readOnly: boolean, err: { set: (m: string) => void }) {
  const v = passkeyView(it.body as ItemBody);
  if (!v) return null;
  const when = (t: number | null) => (t ? new Date(t).toLocaleString() : "");
  const row = (label: string, value: string, data = true) =>
    h("div", { class: "pk-row" }, h("dt", {}, label), h("dd", data ? { translate: "no" } : {}, value));
  const remove = readOnly || client.isOffline ? null : h("button", { type: "button", class: "danger", "data-testid": "passkey-remove" }, "Remove passkey only");
  remove?.addEventListener("click", async () => {
    if (!confirm(`Remove the passkey for ${v.rpId}? The item and its password stay. Make sure you can sign in to this site another way first (a password or another passkey).`)) return;
    err.set("");
    const done = busy(remove, "Removing…");
    const body = withoutPasskey(it.body as ItemBody);
    try {
      const rev = await guarded(() => client.putItem(it.id, it.revision, body, it.vault_id));
      if (rev === undefined) return done();
      const saved: VaultItem = { ...it, revision: rev, updated_at: Date.now(), body };
      items.set(itemKey(saved), saved);
      renderEdit(saved);
    } catch (e) {
      done();
      if (e instanceof ApiError && e.status === 409) {
        await guarded(refresh);
        return err.set("This item was changed on another device. Reopen it and try again.");
      }
      err.set(explain(e));
    }
  });
  return h(
    "fieldset",
    { class: "passkey-box", "data-testid": "passkey-box" },
    h("legend", {}, "Passkey"),
    h(
      "dl",
      { class: "pk" },
      row("Website", v.rpId),
      row("User", v.userDisplayName && v.userDisplayName !== v.userName ? `${v.userName} (${v.userDisplayName})` : v.userName || "—"),
      row("Created", when(v.created_at) || "—"),
      v.last_used_at ? row("Last used", when(v.last_used_at)) : row("Last used", "Not recorded yet", false),
      v.unknown_at ? row("Site stopped accepting it", when(v.unknown_at)) : null,
    ),
    // #1668: the site said (WebAuthn Signal API) it no longer accepts this passkey. Kept, never removed by itself.
    v.unknown_at
      ? h(
          "p",
          { class: "notice", "data-testid": "passkey-unknown", role: "status" },
          "This site says it no longer accepts this passkey. It was not deleted: once you are sure you can sign in another way, remove it with “Remove passkey only”.",
        )
      : null,
    h("p", { class: "muted" }, "Made by the CAP SECURITY browser extension. Its private key stays encrypted in this item and is never shown."),
    remove ? h("div", { class: "row" }, remove) : null,
  );
}

function versionsBox(it: VaultItem, readOnly: boolean, err: { set: (m: string) => void }) {
  const list = h("ul", { class: "pwhist", "data-testid": "versions-list" });
  const note = h("p", { class: "muted", role: "status" });
  let loaded = false;
  const box = h(
    "details",
    { class: "pwhist-box versions-box", "data-testid": "versions" },
    h("summary", {}, "Previous versions"),
    list,
    note,
  ) as HTMLDetailsElement;
  box.addEventListener("toggle", async () => {
    if (!box.open || loaded) return;
    loaded = true;
    note.textContent = "Loading…";
    try {
      const vs = await client.itemHistory(it.id, it.vault_id);
      note.textContent = vs.length ? "" : "No earlier versions. Versions are kept for 30 days (up to 10).";
      for (const v of vs) {
        const restore = readOnly ? null : h("button", { type: "button", class: "ghost", "data-testid": "version-restore" }, "Restore this version");
        restore?.addEventListener("click", async () => {
          if (!confirm(`Restore the version from ${new Date(v.savedAt).toLocaleString()}? The current one is kept in the history.`)) return;
          const done = busy(restore, "Restoring…");
          try {
            const rev = await guarded(() => client.putItem(it.id, it.revision, v.body, it.vault_id));
            if (rev === undefined) return done();
            const saved: VaultItem = { vault_id: it.vault_id, id: it.id, revision: rev, deleted: false, updated_at: Date.now(), body: v.body };
            items.set(itemKey(saved), saved);
            await guarded(refresh);
            renderList();
          } catch (e) {
            done();
            if (e instanceof ApiError && e.status === 409) {
              await guarded(refresh);
              return err.set("This item was changed on another device. Reopen it and try again.");
            }
            err.set(explain(e));
          }
        });
        const who = [v.body.title, typeof v.body.username === "string" ? v.body.username : ""].filter(Boolean).join(" · ");
        list.append(
          h(
            "li",
            { class: "pwhist-row", "data-testid": "version-row" },
            h("span", { class: "muted" }, new Date(v.savedAt).toLocaleString()),
            h("span", { translate: "no" }, who),
            h("span", { class: "btns" }, restore),
          ),
        );
      }
    } catch (e) {
      loaded = false;
      note.textContent = explain(e);
    }
  });
  return box;
}

function historyBox(b: ItemBody, pw: HTMLInputElement) {
  const list = passwordHistory(b);
  let cleared = false;
  if (!list.length) return { el: null, cleared: () => false };
  const rows = list.map((e) => {
    const val = h("code", { class: "pw-old", translate: "no" }, "••••••••");
    const show = h("button", { type: "button", class: "ghost" }, "Show");
    show.addEventListener("click", () => {
      const hidden = show.textContent === "Show";
      val.textContent = hidden ? e.password : "••••••••";
      show.textContent = hidden ? "Hide" : "Show";
    });
    const cp = h("button", { type: "button", class: "ghost" }, "Copy");
    cp.addEventListener("click", () => void copy(e.password, cp));
    const use = h("button", { type: "button", class: "ghost", "data-testid": "pwhist-use" }, "Use");
    use.addEventListener("click", () => {
      pw.value = e.password;
      pw.dispatchEvent(new Event("input"));
    });
    return h(
      "li",
      { class: "pwhist-row" },
      h("span", { class: "muted" }, e.changed_at ? new Date(e.changed_at).toLocaleString() : "—"),
      val,
      h("span", { class: "btns" }, show, cp, use),
    );
  });
  const note = h("p", { class: "muted", role: "status" });
  const clear = h("button", { type: "button", class: "link danger", "data-testid": "pwhist-clear" }, "Clear history");
  const ul = h("ul", { class: "pwhist" }, ...rows);
  clear.addEventListener("click", () => {
    cleared = true;
    ul.remove();
    clear.remove();
    note.textContent = "The history will be removed when you save.";
  });
  const el = h(
    "details",
    { class: "pwhist-box", "data-testid": "pwhist" },
    h("summary", {}, `Password history (${list.length})`),
    ul,
    h("p", {}, clear),
    note,
  );
  return { el, cleared: () => cleared };
}
