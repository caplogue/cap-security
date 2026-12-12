// cap export / cap import: the parts that do not need a server (#1670 adds the CXF format).
import { type DuplicateMode, type ExportKind, IMPORT_SOURCE_NAMES, type ImportResult, PLAINTEXT_EXPORTS } from "@cap/core";

export const EXPORT_FORMATS: readonly ExportKind[] = ["encrypted", "json", "csv", "cxf"];

/** --format: encrypted (default), json, csv or cxf. */
export function exportFormat(flag: unknown): ExportKind {
  const kind = typeof flag === "string" ? flag : "encrypted";
  if (!(EXPORT_FORMATS as readonly string[]).includes(kind)) throw new Error("--format must be encrypted, json, csv or cxf");
  return kind as ExportKind;
}

/** The warning before a clear export (cxf also holds the passkeys' private keys). */
export function plaintextWarning(kind: ExportKind): string | null {
  if (!PLAINTEXT_EXPORTS.includes(kind)) return null;
  const what = kind === "cxf" ? "every password and every passkey's private key" : "every password";
  return (
    `WARNING: a ${kind} export holds ${what} in clear. Anyone who gets the file can read them all${kind === "cxf" ? " and sign in with the passkeys" : ""}.\n` +
    "Prefer --format encrypted. Delete the file as soon as you no longer need it.\n"
  );
}

/** What cap import prints after the items were saved. */
export function importReport(r: ImportResult, n: { added: number; replaced: number; duplicates: number }, mode: DuplicateMode): string {
  const passkeys = r.items.filter((i) => i.body.passkey).length;
  let s =
    `${IMPORT_SOURCE_NAMES[r.source]}: ${n.added} added, ${n.replaced} replaced, ${n.duplicates} duplicates` +
    `${mode === "skip" ? " skipped" : mode === "replace" ? " merged" : ""}, ${r.skipped.length} not imported, ` +
    `${r.partial.length} left out of imported items (personal vault).\n`;
  if (passkeys) s += `  ${passkeys} item${passkeys === 1 ? "" : "s"} in the file carried a passkey.\n`;
  for (const p of r.skipped) s += `  not imported: ${p.where}: ${p.reason}\n`;
  for (const p of r.partial) s += `  left out: ${p.where}: ${p.reason}\n`;
  return s;
}
