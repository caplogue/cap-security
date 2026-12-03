// Vault export and import. Everything here runs on the device: the server is
// never sent a plaintext item, an export file or the export password.
//
// Formats:
//   encrypted  JSON envelope; key = HKDF(Argon2id(export password, salt), "cap/v1/export"),
//              data = AES-GCM(key, JSON of the items, aad="cap/v1/export|<version>")
//   json       the same item list in clear (warn before writing it)
//   csv        Bitwarden's CSV column order, so other password managers can read it (in clear)
import { deriveMasterKey, hkdf, newSalt, unwrap, wrap } from "./crypto.ts";
import { fromB64url, fromUtf8, toB64url, utf8 } from "./encoding.ts";
import { DEFAULT_KDF, type KdfParams } from "./params.ts";
import type { ItemBody } from "./client.ts";

export const EXPORT_FORMAT = "cap-export";
export const EXPORT_VERSION = 1;
const EXPORT_LABEL = "cap/v1/export";
const exportAad = (version: number) => `${EXPORT_LABEL}|${version}`;

export type ExportKind = "encrypted" | "json" | "csv";
/** Formats that write secrets in clear: the UI must warn and ask before writing them. */
export const PLAINTEXT_EXPORTS: readonly ExportKind[] = ["json", "csv"];

export interface ExportItem {
  /** vault the item came from (informational; import puts items where the caller says) */
  vault_id?: string;
  body: ItemBody;
}

interface PlainEnvelope {
  format: typeof EXPORT_FORMAT;
  version: number;
  encrypted: false;
  exported_at: string;
  items: ExportItem[];
}

interface EncryptedEnvelope {
  format: typeof EXPORT_FORMAT;
  version: number;
  encrypted: true;
  exported_at: string;
  kdf: KdfParams;
  salt: string;
  data: string;
}

const now = () => new Date().toISOString();

export function exportJson(items: ExportItem[]): string {
  const env: PlainEnvelope = { format: EXPORT_FORMAT, version: EXPORT_VERSION, encrypted: false, exported_at: now(), items };
  return JSON.stringify(env, null, 2);
}

/** Encrypted export. The export password should differ from the master password (not enforced). */
export async function exportEncrypted(items: ExportItem[], exportPassword: string, kdf: KdfParams = DEFAULT_KDF): Promise<string> {
  if (!exportPassword) throw new Error("empty export password");
  const salt = newSalt();
  const mk = await deriveMasterKey(exportPassword, salt, kdf);
  const key = await hkdf(mk, EXPORT_LABEL);
  mk.fill(0);
  const data = await wrap(key, utf8(JSON.stringify(items)), exportAad(EXPORT_VERSION));
  key.fill(0);
  const env: EncryptedEnvelope = {
    format: EXPORT_FORMAT, version: EXPORT_VERSION, encrypted: true, exported_at: now(), kdf, salt: toB64url(salt), data,
  };
  return JSON.stringify(env, null, 2);
}

/** Bitwarden CSV columns (login items). */
export const CSV_COLUMNS = ["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"] as const;

const csvCell = (v: unknown): string => {
  const s = v === undefined || v === null ? "" : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/** Fields we keep inside the item but that have no Bitwarden column go to "fields" as `name: value` lines. */
const CSV_MAPPED = new Set(["title", "notes", "url", "username", "password", "totp", "folder", "favorite"]);

export function exportCsv(items: ExportItem[]): string {
  const rows = [CSV_COLUMNS.join(",")];
  for (const { body: b } of items) {
    const extra = Object.entries(b)
      .filter(([k, v]) => !CSV_MAPPED.has(k) && v !== undefined && v !== null && typeof v !== "object")
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join("\n");
    rows.push(
      [ typeof b.folder === "string" ? b.folder : "", b.favorite === true ? "1" : "", b.kind === "note" ? "note" : "login", b.title, b.notes, extra, "", b.url, b.username, b.password, typeof b.totp === "string" ? b.totp : "" ]
        .map(csvCell)
        .join(","),
    );
  }
  return rows.join("\r\n") + "\r\n";
}

export async function buildExport(items: ExportItem[], kind: ExportKind, exportPassword?: string): Promise<{ text: string; filename: string; mime: string }> {
  const stamp = now().slice(0, 10);
  if (kind === "encrypted") {
    return { text: await exportEncrypted(items, exportPassword ?? ""), filename: `cap-export-${stamp}.encrypted.json`, mime: "application/json" };
  }
  if (kind === "json") return { text: exportJson(items), filename: `cap-export-${stamp}.json`, mime: "application/json" };
  return { text: exportCsv(items), filename: `cap-export-${stamp}.csv`, mime: "text/csv" };
}

function checkItems(v: unknown): ExportItem[] {
  if (!Array.isArray(v)) throw new Error("not a CAP SECURITY export");
  return v.map((it) => {
    const b = (it as ExportItem)?.body;
    if (!b || typeof b !== "object" || Array.isArray(b) || typeof b.title !== "string") throw new Error("an item in the export is malformed");
    return { ...(typeof (it as ExportItem).vault_id === "string" ? { vault_id: (it as ExportItem).vault_id } : {}), body: b };
  });
}

/** Whether a CAP SECURITY export file is encrypted (so the UI knows to ask for the export password). */
export function isEncryptedExport(text: string): boolean {
  try {
    const e = JSON.parse(text);
    return e?.format === EXPORT_FORMAT && e.encrypted === true;
  } catch {
    return false;
  }
}

/** Reads a CAP SECURITY export (encrypted or plain JSON). A wrong export password throws "decryption failed". */
export async function readExport(text: string, exportPassword?: string): Promise<ExportItem[]> {
  let env: PlainEnvelope | EncryptedEnvelope;
  try {
    env = JSON.parse(text);
  } catch {
    throw new Error("not a CAP SECURITY export");
  }
  if (env?.format !== EXPORT_FORMAT || env.version !== EXPORT_VERSION) throw new Error("not a CAP SECURITY export (or a newer version)");
  if (!env.encrypted) return checkItems(env.items);
  if (!exportPassword) throw new Error("this export is encrypted: the export password is needed");
  // deriveMasterKey refuses KDF parameters outside the allowed range, so a
  // crafted file cannot make the import hang or run with a weak KDF.
  const mk = await deriveMasterKey(exportPassword, fromB64url(env.salt), env.kdf);
  const key = await hkdf(mk, EXPORT_LABEL);
  mk.fill(0);
  try {
    return checkItems(JSON.parse(fromUtf8(await unwrap(key, env.data, exportAad(env.version)))));
  } finally {
    key.fill(0);
  }
}
