// ---------- export and import (Security screen) ----------
// Runs entirely in this page: items are decrypted here, the file is built here
// and handed to the browser as a download. The server never sees the export.

import { buildExport, DUPLICATE_MODES, type DuplicateMode, type ExportKind, IMPORT_ACCEPT, IMPORT_SOURCE_NAMES, importNeedsPassword, PLAINTEXT_EXPORTS, readImport } from "@cap/core";
import { MIN_MASTER_PASSWORD } from "../config.ts";
import { busy, download, errorBox, explain, field, h } from "./dom.ts";
import { client, items, state } from "./state.ts";
import { guarded, refresh } from "./install.ts";

/** The export page ("export") or the import page ("import") of Security: one form each. */
export function exportSection(part: "export" | "import"): HTMLElement {
  const err = errorBox();
  const done = h("p", { class: "notice", hidden: true, role: "status" });
  const kind = h(
    "select",
    { name: "export-format" },
    h("option", { value: "encrypted" }, "Encrypted (recommended)"),
    h("option", { value: "json" }, "JSON — in clear"),
    h("option", { value: "csv" }, "CSV (Bitwarden columns) — in clear"),
  );
  const master = h("input", { type: "password", name: "export-master", autocomplete: "current-password", required: true });
  const pw1 = h("input", { type: "password", name: "export-password", autocomplete: "new-password", minlength: String(MIN_MASTER_PASSWORD) });
  const pw2 = h("input", { type: "password", name: "export-password2", autocomplete: "new-password" });
  const pwFields = h("div", {}, field("Export password (to open the file later)", pw1), field("Repeat export password", pw2));
  const warn = h(
    "p",
    { class: "error", hidden: true },
    "This file will hold every password in clear. Anyone who gets it can read them all. Store it offline and delete it when you no longer need it.",
  );
  const sync = () => {
    const plain = PLAINTEXT_EXPORTS.includes(kind.value as ExportKind);
    pwFields.hidden = plain;
    warn.hidden = !plain;
  };
  kind.addEventListener("change", sync);
  const go = h("button", { type: "submit", class: "primary" }, "Export");
  const form = h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        done.hidden = true;
        const k = kind.value as ExportKind;
        if (k === "encrypted") {
          if (pw1.value.length < MIN_MASTER_PASSWORD) return err.set(`Use at least ${MIN_MASTER_PASSWORD} characters for the export password.`);
          if (pw1.value !== pw2.value) return err.set("The export passwords do not match.");
        } else if (!confirm(`Export every password IN CLEAR as ${k.toUpperCase()}? Anyone who gets the file can read them all.`)) {
          return;
        }
        const stop = busy(go, "Exporting…");
        try {
          const items = await guarded(() => client.exportItems(state.email, master.value));
          if (!items) return;
          const out = await buildExport(items, k, k === "encrypted" ? pw1.value : undefined);
          download(new Blob([out.text], { type: out.mime }), out.filename);
          done.textContent = `Exported ${items.length} items to ${out.filename}.`;
          done.hidden = false;
        } catch (e2) {
          err.set(e2 instanceof Error && e2.message === "wrong master password" ? "Wrong master password." : explain(e2));
        } finally {
          master.value = pw1.value = pw2.value = "";
          stop();
        }
      },
    },
    field("Format", kind),
    warn,
    pwFields,
    field("Master password (asked again for every export)", master),
    go,
  );

  const file = h("input", { type: "file", name: "import-file", accept: IMPORT_ACCEPT });
  const ipw = h("input", { type: "password", name: "import-password", autocomplete: "off" });
  // a wrapper: .field sets display, which would override [hidden] on the label itself
  const ipwField = h("div", { hidden: true }, field("Export password of the file", ipw));
  const dup = h("select", { name: "import-duplicates" }, ...DUPLICATE_MODES.map((m) => h("option", { value: m.value }, m.label)));
  const skippedBox = h("details", { hidden: true, "data-testid": "import-skipped" });
  let data: Uint8Array | null = null;
  file.addEventListener("change", async () => {
    const f = file.files?.[0];
    data = f ? new Uint8Array(await f.arrayBuffer()) : null;
    ipwField.hidden = !data || !importNeedsPassword(data);
  });
  const imp = h("button", { type: "submit", class: "ghost" }, "Import");
  const importForm = h(
    "form",
    {
      onsubmit: async (e: Event) => {
        e.preventDefault();
        err.set("");
        done.hidden = true;
        skippedBox.hidden = true;
        skippedBox.removeAttribute("open"); // each import's list starts folded
        skippedBox.replaceChildren();
        if (!data) return err.set("Choose a file to import first.");
        const stop = busy(imp, "Importing…");
        try {
          // read and parsed here; items are encrypted on this device before upload
          const r = await readImport(data, importNeedsPassword(data) ? ipw.value : undefined);
          const n = await guarded(() => client.importWithDuplicates(r.items, dup.value as DuplicateMode));
          if (n === undefined) return;
          await guarded(refresh);
          const parts = [`${n.added} added`];
          if (n.replaced) parts.push(`${n.replaced} replaced`);
          if (n.duplicates) parts.push(`${n.duplicates} duplicates ${dup.value === "skip" ? "skipped" : "merged"}`);
          if (r.skipped.length) parts.push(`${r.skipped.length} not imported`);
          // imported, but something in the item could not come along (a passkey, an attached file, a code)
          if (r.partial.length) parts.push(`${r.partial.length} ${r.partial.length === 1 ? "thing" : "things"} left out of imported items`);
          done.textContent = `${IMPORT_SOURCE_NAMES[r.source]}: ${parts.join(", ")} (personal vault).`;
          done.hidden = false;
          const told = [
            ...r.skipped.map((p) => `not imported — ${p.where}: ${p.reason}`),
            ...r.partial.map((p) => `left out — ${p.where}: ${p.reason}`),
          ];
          if (told.length) {
            skippedBox.append(
              h("summary", {}, [r.skipped.length ? `${r.skipped.length} not imported` : "", r.partial.length ? `${r.partial.length} left out` : ""].filter(Boolean).join(", ") + " — why"),
              h("ul", {}, ...told.map((t) => h("li", {}, t))),
            );
            skippedBox.hidden = false;
          }
        } catch (e2) {
          err.set(e2 instanceof Error && e2.message === "decryption failed" ? "Wrong export password." : explain(e2));
        } finally {
          ipw.value = "";
          stop();
        }
      },
    },
    h("p", { class: "muted" }, "From Bitwarden (JSON or CSV), 1Password (1PUX or CSV), Chrome, Edge, Firefox, Safari (CSV) or a CAP SECURITY export. The file is read on this device; delete a file in clear when you are done."),
    field("File", file),
    ipwField,
    field("Same URL and username as an item already there", dup),
    imp,
    skippedBox,
  );
  sync();
  return h(
    "div",
    { class: "section", "data-testid": part },
    h("h2", {}, part === "export" ? "Export" : "Import"),
    part === "export"
      ? h("p", { class: "muted" }, "Export writes every item of every vault to a file on this device. Nothing is sent to the server.")
      : h("p", { class: "muted" }, "Import adds the items of a file from another password manager or a CAP SECURITY export to your personal vault."),
    part === "export" ? form : importForm,
    done,
    err,
  );
}
