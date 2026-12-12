// Import from other password managers. Like export.ts, everything here runs on
// the device: the file is read and parsed in the browser or the CLI, and items
// reach the server only through CapClient.putItem, i.e. encrypted.
//
// Supported files (detected from the content, not the file name):
//   CAP SECURITY export        encrypted or plain JSON (export.ts)
//   Bitwarden                  JSON (unencrypted export) and CSV
//   1Password                  1PUX (a zip holding export.data) and CSV (1Password 8)
//   Chrome / Edge / Brave      CSV  name,url,username,password,note
//   Firefox                    CSV  url,username,password,httpRealm,formActionOrigin,guid,…
//   Safari / iCloud Keychain   CSV  Title,URL,Username,Password,Notes,OTPAuth
//   Credential Exchange (CXF)  JSON (FIDO Alliance CXF 1.0, passkeys included; cxf.ts)
// Rows that cannot be imported are returned with a reason instead of being dropped silently
// (`skipped`), and so is any part of an imported item that could not come along (`partial`:
// passkeys, attached files, codes that are not time-based). Payment cards and identities
// (Bitwarden JSON, 1Password 1PUX) become card and address items (kinds.ts). Everything else an item carries
// that has no field of its own here (tags, custom fields, extra URLs) goes into its notes;
// a Bitwarden folder becomes the item's folder (folders.ts).
import { passwordHistory } from "./pwhistory.ts";
import { trimTrailing } from "./encoding.ts";
import { withFolder } from "./folders.ts";
import { type ExportItem, isEncryptedExport, readExport } from "./export.ts";
import type { ItemBody } from "./client.ts";
import { parseTotp } from "./totp.ts";
import { isCxf, readCxf, toStoredPasskey } from "./cxf.ts";
import type { StoredPasskey } from "./passkey.ts";

export type ImportSource =
  | "cap"
  | "bitwarden-json"
  | "bitwarden-csv"
  | "1password-1pux"
  | "1password-csv"
  | "chrome-csv"
  | "firefox-csv"
  | "safari-csv"
  | "cxf";

export const IMPORT_SOURCE_NAMES: Record<ImportSource, string> = {
  cap: "CAP SECURITY export",
  "bitwarden-json": "Bitwarden (JSON)",
  "bitwarden-csv": "Bitwarden (CSV)",
  "1password-1pux": "1Password (1PUX)",
  "1password-csv": "1Password (CSV)",
  "chrome-csv": "Chrome / Edge (CSV)",
  "firefox-csv": "Firefox (CSV)",
  "safari-csv": "Safari / iCloud Keychain (CSV)",
  cxf: "Credential Exchange (CXF)",
};

/** File types to offer in a file picker. */
export const IMPORT_ACCEPT = ".json,.csv,.1pux,application/json,text/csv";

export interface ImportProblem {
  /** where in the file: "row 12" (CSV, counting the header as row 1) or "item 3 (title)" */
  where: string;
  reason: string;
}

export interface ImportResult {
  source: ImportSource;
  items: ExportItem[];
  /** rows / items not imported at all */
  skipped: ImportProblem[];
  /** imported, but something in the item could not come along (one entry per thing) */
  partial: ImportProblem[];
}

/** Refuse files larger than this (bytes, also the limit for the unpacked 1PUX data). */
export const IMPORT_MAX_BYTES = 64 * 1024 * 1024;

// ---------- entry points ----------

/** Whether the file needs a password to read (an encrypted CAP SECURITY export). */
export function importNeedsPassword(data: Uint8Array | string): boolean {
  if (typeof data !== "string" && isZip(data)) return false;
  return isEncryptedExport(asText(data));
}

/**
 * Reads a file from any supported password manager. `password` is only used
 * for an encrypted CAP SECURITY export. Throws when the file is not
 * recognised at all; rows it cannot use are listed in `skipped`.
 */
export async function readImport(data: Uint8Array | string, password?: string): Promise<ImportResult> {
  const size = typeof data === "string" ? data.length : data.byteLength;
  if (size > IMPORT_MAX_BYTES) throw new Error("the file is too large to import");
  if (typeof data !== "string" && isZip(data)) {
    const raw = await unzipEntry(data, (name) => name === "export.data" || name.endsWith("/export.data"));
    if (!raw) throw new Error("this zip file is not a 1Password export (no export.data inside)");
    return read1pux(parseJson(asText(raw), "1Password export.data"));
  }
  const text = asText(data);
  const t = text.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) {
    const j = parseJson(t, "JSON file");
    if (j && typeof j === "object" && (j as { format?: unknown }).format === "cap-export") {
      return { source: "cap", items: await readExport(t, password), skipped: [], partial: [] };
    }
    // before 1PUX: a CXF header also has "accounts"
    if (isCxf(j)) return { source: "cxf", ...(await readCxf(j)) };
    if (j && typeof j === "object" && Array.isArray((j as { accounts?: unknown }).accounts)) return read1pux(j);
    if (j && typeof j === "object" && ("items" in j || "encrypted" in j)) return readBitwardenJson(j as BitwardenJson);
    throw new Error("unrecognised JSON file: export from Bitwarden (JSON, not encrypted), 1Password (1PUX), a Credential Exchange (CXF) file or CAP SECURITY");
  }
  return readCsvFile(text);
}

// ---------- helpers ----------

function asText(data: Uint8Array | string): string {
  const s = typeof data === "string" ? data : new TextDecoder("utf-8").decode(data);
  return s.charCodeAt(0) === 0xfeff ? s.slice(1) : s;
}

function parseJson(text: string, what: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`the ${what} is not valid JSON`);
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");

/** host of a URL, for a title when the file has none */
function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

/** Joins non-empty note parts with a blank line. */
const joinNotes = (...parts: (string | undefined)[]) => parts.filter((p) => p && p.trim()).join("\n\n");

/** Splits a cell holding several URIs ("https://a,https://b", as Bitwarden's CSV writes them). */
function splitUris(cell: string): string[] {
  const parts = cell.includes("://") ? cell.split(/,(?=\s*[a-z][a-z0-9+.-]*:\/\/)/i) : cell.split(",");
  return parts.map((u) => u.trim()).filter(Boolean);
}

/** "Other URLs:" note part for every URL after the first. */
const otherUrls = (urls: string[]) => (urls.length > 1 ? `Other URLs:\n${urls.slice(1).join("\n")}` : "");

/**
 * Builds an item body, leaving out empty fields. Returns null when there is nothing to keep.
 * A code that is not a usable TOTP (Steam, HOTP, a malformed link) is kept in the notes and reported to `lost`.
 */
function makeBody(
  f: { title?: string; url?: string; username?: string; password?: string; notes?: string; totp?: string },
  lost?: (reason: string) => void,
): ItemBody | null {
  const url = (f.url ?? "").trim();
  const username = f.username ?? "";
  const password = f.password ?? "";
  let notes = f.notes ?? "";
  let totp = (f.totp ?? "").trim();
  if (totp) {
    try {
      parseTotp(totp);
    } catch (e) {
      notes = joinNotes(notes, `One-time code (cannot be generated here): ${totp}`);
      lost?.(`the one-time code is not a time-based (TOTP) code that can be generated here (${(e as Error).message}); it is kept in the notes`);
      totp = "";
    }
  }
  if (!url && !username && !password && !notes.trim() && !totp && !(f.title ?? "").trim()) return null;
  const title = (f.title ?? "").trim() || hostOf(url) || username || "Untitled";
  const b: ItemBody = { title };
  if (username) b.username = username;
  if (password) b.password = password;
  if (url) b.url = url;
  if (notes) b.notes = notes;
  if (totp) b.totp = totp;
  return b;
}

/** "MM/YY" from a month and a year ("1", "2029" → "01/29"); "" when either is missing or not a number. */
function cardExpiry(month: unknown, year: unknown): string {
  const m = Number(str(month).trim());
  const y = str(year).trim();
  if (!Number.isInteger(m) || m < 1 || m > 12 || !/^\d{2}(\d{2})?$/.test(y)) return "";
  return `${String(m).padStart(2, "0")}/${y.slice(-2)}`;
}

/**
 * A card or address item (kinds.ts): empty fields are left out. Returns null when
 * there is nothing at all to keep. Fields that have no place of their own are in `notes`.
 */
function makeKindBody(kind: "card" | "address", title: string, fields: Record<string, string>, notes: string): ItemBody | null {
  const kept = Object.entries(fields)
    .map(([k, v]) => [k, (v ?? "").trim()] as const)
    .filter(([, v]) => v);
  if (!title.trim() && !kept.length && !notes.trim()) return null;
  const fallback = kind === "card" ? fields.card_holder || "Payment card" : fields.full_name || "Address";
  const b: ItemBody = { title: title.trim() || fallback.trim() || (kind === "card" ? "Payment card" : "Address"), kind };
  for (const [k, v] of kept) b[k] = v;
  if (notes.trim()) b.notes = notes;
  return b;
}

/** "Label: value" lines for the values that are not empty. */
const lines = (pairs: [string, unknown][]) =>
  pairs
    .map(([k, v]) => [k, str(v).trim()] as const)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");

// ---------- CSV ----------

/** RFC 4180 CSV: quoted fields, "" escapes, CRLF or LF, newlines inside quotes. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 2;
          continue;
        }
        quoted = false;
        i++;
        continue;
      }
      cell += c;
      i++;
      continue;
    }
    if (c === '"' && cell === "") {
      quoted = true;
      i++;
    } else if (c === ",") {
      row.push(cell);
      cell = "";
      i++;
    } else if (c === "\r" || c === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
      i += c === "\r" && text[i + 1] === "\n" ? 2 : 1;
    } else {
      cell += c;
      i++;
    }
  }
  if (quoted) throw new Error("the CSV file ends inside a quoted field");
  if (cell !== "" || row.length) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

type Cols = Map<string, number>;
const norm = (h: string) => h.trim().toLowerCase().replace(/[\s_-]+/g, "");

function detectCsv(cols: Cols): ImportSource | null {
  const has = (...k: string[]) => k.every((x) => cols.has(x));
  if (has("loginuri") || has("loginpassword")) return "bitwarden-csv";
  if (has("url", "username", "password") && (has("httprealm") || has("formactionorigin") || has("guid"))) return "firefox-csv";
  if (has("title", "password") && (has("archived") || has("favorite") || has("tags"))) return "1password-csv";
  if (has("title", "url", "username", "password")) return "safari-csv";
  if (has("name", "url", "username", "password")) return "chrome-csv";
  // older 1Password and other exports: Title, Website/URL, Username, Password
  if (has("title", "password") && (has("website") || has("url") || has("username"))) return "1password-csv";
  return null;
}

function readCsvFile(text: string): ImportResult {
  const rows = parseCsv(text);
  const header = rows[0];
  if (!header) throw new Error("the file is empty");
  const cols: Cols = new Map();
  header.forEach((h, i) => {
    const k = norm(h);
    if (!cols.has(k)) cols.set(k, i);
  });
  const source = detectCsv(cols);
  if (!source) {
    throw new Error("unrecognised CSV columns: export from Bitwarden, 1Password, Chrome, Edge, Firefox or Safari (Passwords → Export)");
  }
  const get = (r: string[], ...names: string[]) => {
    for (const nm of names) {
      const i = cols.get(nm);
      if (i !== undefined && r[i] !== undefined && r[i] !== "") return r[i];
    }
    return "";
  };
  const items: ExportItem[] = [];
  const skipped: ImportProblem[] = [];
  const partial: ImportProblem[] = [];
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    if (row.length === 1 && row[0] === "") continue; // blank line
    const where = `row ${r + 1}`;
    const lost = (reason: string) => partial.push({ where, reason });
    if (row.length < header.length - 1 && row.length < 3) {
      skipped.push({ where, reason: `only ${row.length} of ${header.length} columns` });
      continue;
    }
    let body: ItemBody | null = null;
    if (source === "bitwarden-csv") {
      const type = get(row, "type").toLowerCase();
      if (type && type !== "login" && type !== "note") {
        skipped.push({
          where,
          reason: type === "card" || type === "identity"
            ? `Bitwarden's CSV export has no ${type} fields; export as ".json" to bring ${type === "card" ? "cards" : "identities"} along`
            : `Bitwarden item type "${type}" is not supported yet`,
        });
        continue;
      }
      const uris = splitUris(get(row, "loginuri"));
      const folder = get(row, "folder");
      body = makeBody(
        {
          title: get(row, "name"),
          url: uris[0],
          username: get(row, "loginusername"),
          password: get(row, "loginpassword"),
          totp: get(row, "logintotp"),
          notes: joinNotes(get(row, "notes"), get(row, "fields"), otherUrls(uris)),
        },
        lost,
      );
      if (body) {
        body = withFolder(body, folder);
        if (/^(1|true)$/i.test(get(row, "favorite"))) body.favorite = true;
      }
    } else if (source === "firefox-csv") {
      const url = get(row, "url");
      body = makeBody({ url, username: get(row, "username"), password: get(row, "password") });
    } else if (source === "chrome-csv") {
      body = makeBody({ title: get(row, "name"), url: get(row, "url"), username: get(row, "username"), password: get(row, "password"), notes: get(row, "note", "notes") });
    } else if (source === "safari-csv") {
      body = makeBody({ title: get(row, "title"), url: get(row, "url"), username: get(row, "username"), password: get(row, "password"), notes: get(row, "notes"), totp: get(row, "otpauth") }, lost);
    } else {
      const tags = get(row, "tags");
      body = makeBody(
        {
          title: get(row, "title"),
          url: get(row, "url", "website", "loginurl"),
          username: get(row, "username", "loginusername"),
          password: get(row, "password", "loginpassword"),
          totp: get(row, "otpauth", "onetimepassword"),
          notes: joinNotes(get(row, "notes", "notesplain"), tags ? `Tags: ${tags}` : ""),
        },
        lost,
      );
    }
    if (!body) skipped.push({ where, reason: "the row is empty" });
    else items.push({ body });
  }
  return { source, items, skipped, partial };
}

// ---------- Bitwarden JSON ----------

interface BitwardenJson {
  encrypted?: boolean;
  passwordProtected?: boolean;
  items?: unknown;
  folders?: { id?: string; name?: string }[];
  collections?: { id?: string; name?: string }[];
}

interface BwItem {
  type?: number;
  name?: string;
  notes?: string | null;
  folderId?: string | null;
  favorite?: boolean;
  collectionIds?: string[] | null;
  login?: {
    uris?: { uri?: string | null }[] | null;
    username?: string | null;
    password?: string | null;
    totp?: string | null;
    fido2Credentials?: unknown[] | null;
  } | null;
  passwordHistory?: { password?: string | null; lastUsedDate?: string | null }[] | null;
  card?: { cardholderName?: string | null; brand?: string | null; number?: string | null; expMonth?: string | null; expYear?: string | null; code?: string | null } | null;
  identity?: Record<string, string | null | undefined> | null;
  /** type 0 text, 1 hidden, 2 boolean, 3 linked (value null, linkedId names the field) */
  fields?: { name?: string | null; value?: string | null; type?: number; linkedId?: number | null }[] | null;
}

/** Bitwarden linked custom fields (login items). */
const BW_LINKED: Record<number, string> = { 100: "Username", 101: "Password" };

const BW_TYPES: Record<number, string> = { 5: "SSH key" };

/**
 * Bitwarden's credentialId: a GUID whose 16 bytes (in the order written) are the WebAuthn id, or
 * "b64." + base64url for an id that is not a GUID.
 */
export function bitwardenCredentialId(id: string): string {
  if (id.startsWith("b64.")) return id.slice(4);
  const hex = id.replace(/-/g, "");
  if (/^[0-9a-fA-F]{32}$/.test(hex)) {
    const b = new Uint8Array(16);
    for (let i = 0; i < 16; i++) b[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return toB64(b);
  }
  return id;
}

const toB64 = (b: Uint8Array) => trimTrailing(btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_"), "=");

/** #1670: a Bitwarden fido2Credentials entry with its private key (keyValue) → StoredPasskey, or why not. */
async function bitwardenPasskey(c: unknown): Promise<StoredPasskey | string> {
  const f = (c && typeof c === "object" ? c : {}) as Record<string, unknown>;
  if (typeof f.keyValue !== "string" || !f.keyValue) {
    return "the passkey stays in Bitwarden (its private key is not in this export); sign in with the password, then add a new passkey";
  }
  if (str(f.keyAlgorithm) && str(f.keyAlgorithm) !== "ECDSA") return `the passkey's key is ${str(f.keyAlgorithm)}, not ES256 (ECDSA P-256); sign in with the password, then add a new passkey`;
  const created = Date.parse(str(f.creationDate));
  return toStoredPasskey({
    credentialId: bitwardenCredentialId(str(f.credentialId)), rpId: str(f.rpId), userHandle: str(f.userHandle), userName: str(f.userName),
    userDisplayName: str(f.userDisplayName), key: f.keyValue, ...(created ? { created_at: created } : {}),
  });
}

async function readBitwardenJson(j: BitwardenJson): Promise<ImportResult> {
  if (j.encrypted || j.passwordProtected) {
    throw new Error("this Bitwarden export is encrypted: export again as \".json\" (not \".json (Encrypted)\") or as \".csv\"");
  }
  if (!Array.isArray(j.items)) throw new Error("unrecognised Bitwarden file (no items)");
  const items: ExportItem[] = [];
  const skipped: ImportProblem[] = [];
  const partial: ImportProblem[] = [];
  const names = (list: { id?: string; name?: string }[] | undefined) => new Map((Array.isArray(list) ? list : []).map((x) => [str(x?.id), str(x?.name)]));
  const folders = names(j.folders);
  const collections = names(j.collections);
  for (const [i, it] of (j.items as BwItem[]).entries()) {
    const where = `item ${i + 1}${it?.name ? ` (${it.name})` : ""}`;
    const mine: ImportProblem[] = [];
    const lost = (reason: string) => mine.push({ where, reason });
    if (!it || typeof it !== "object") {
      skipped.push({ where, reason: "malformed item" });
      continue;
    }
    if (it.type !== 1 && it.type !== 2 && it.type !== 3 && it.type !== 4) {
      skipped.push({ where, reason: `Bitwarden ${BW_TYPES[it.type ?? 0] ?? `type ${str(it.type)}`} items are not supported yet` });
      continue;
    }
    const uris = (it.login?.uris ?? []).map((u) => str(u?.uri)).filter(Boolean);
    const fields = (it.fields ?? [])
      .filter((f) => f && (f.name || f.value || f.type === 3))
      .map((f) => `${str(f.name)}: ${f.type === 3 ? `(linked to ${BW_LINKED[f.linkedId ?? 0] ?? "another field"})` : str(f.value)}`);
    const folder = it.folderId ? folders.get(it.folderId) : "";
    const cols = (it.collectionIds ?? []).map((id) => collections.get(id)).filter(Boolean);
    // #1670: an unencrypted Bitwarden export carries the passkey's private key (keyValue); then it comes along
    const passkeys: StoredPasskey[] = [];
    for (const c of Array.isArray(it.login?.fido2Credentials) ? it.login!.fido2Credentials! : []) {
      const pk = await bitwardenPasskey(c);
      if (typeof pk === "string") lost(pk);
      else passkeys.push(pk);
    }
    const tail = [fields.join("\n"), otherUrls(uris), cols.length ? `Collections: ${cols.join(", ")}` : ""];
    let body: ItemBody | null;
    if (it.type === 3) {
      const c = it.card ?? {};
      body = makeKindBody(
        "card",
        str(it.name),
        { card_holder: str(c.cardholderName), card_number: str(c.number), card_expiry: cardExpiry(c.expMonth, c.expYear), card_cvc: str(c.code) },
        joinNotes(str(it.notes), lines([["Brand", c.brand]]), ...tail),
      );
    } else if (it.type === 4) {
      const d = it.identity ?? {};
      const g = (k: string) => str(d[k]).trim();
      body = makeKindBody(
        "address",
        str(it.name),
        {
          full_name: [g("title"), g("firstName"), g("middleName"), g("lastName")].filter(Boolean).join(" "),
          address1: g("address1"),
          address2: [g("address2"), g("address3")].filter(Boolean).join(", "),
          city: g("city"),
          region: g("state"),
          postal_code: g("postalCode"),
          country: g("country"),
          phone: g("phone"),
          email: g("email"),
        },
        joinNotes(
          str(it.notes),
          lines([["Company", d.company], ["Social security number", d.ssn], ["Username", d.username], ["Passport number", d.passportNumber], ["Licence number", d.licenseNumber]]),
          ...tail,
        ),
      );
    } else body = makeBody(
      {
        title: str(it.name),
        url: uris[0],
        username: str(it.login?.username),
        password: str(it.login?.password),
        totp: str(it.login?.totp),
        notes: joinNotes(str(it.notes), fields.join("\n"), otherUrls(uris), cols.length ? `Collections: ${cols.join(", ")}` : ""),
      },
      lost,
    );
    if (body && it.type === 1 && Array.isArray(it.passwordHistory) && it.passwordHistory.length) {
      const hist = it.passwordHistory
        .map((e) => ({ password: str(e?.password), changed_at: Date.parse(str(e?.lastUsedDate)) || 0 }))
        .filter((e) => e.password);
      const clean = passwordHistory({ title: "", password_history: hist });
      if (clean.length) body.password_history = clean;
    }
    if (body) {
      body = withFolder(body, folder);
      if (it.favorite === true) body.favorite = true;
    }
    if (!body) skipped.push({ where, reason: "the item is empty" });
    else {
      // one passkey per item here: the first goes with the login, any other becomes its own item
      items.push({ body: passkeys[0] ? { ...body, passkey: passkeys[0] } : body });
      for (const pk of passkeys.slice(1)) items.push({ body: { title: body.title, url: `https://${pk.rpId}`, ...(pk.userName ? { username: pk.userName } : {}), passkey: pk } });
      partial.push(...mine);
    }
  }
  return { source: "bitwarden-json", items, skipped, partial };
}

// ---------- 1Password 1PUX ----------

interface OpField {
  title?: string;
  /** stable field id: "ccnum", "cvv", "expiry", "firstname", "address", "defphone", … */
  id?: string;
  value?: Record<string, unknown>;
}
interface OpItem {
  state?: string;
  categoryUuid?: string;
  trashed?: boolean;
  overview?: { title?: string; url?: string; urls?: { url?: string }[]; tags?: string[] };
  details?: {
    loginFields?: { designation?: string; value?: string; name?: string; fieldType?: string }[];
    notesPlain?: string;
    password?: string;
    sections?: { title?: string; name?: string; fields?: OpField[] }[];
    passkey?: unknown;
  };
}

// 1Password categories: 001 Login, 003 Secure Note, 005 Password are imported as logins / notes,
// 002 Credit Card as a card and 004 Identity as an address; the rest are listed as skipped.
const OP_SUPPORTED = new Set(["001", "002", "003", "004", "005"]);
const OP_NAMES: Record<string, string> = {
  "006": "document", "100": "software licence", "101": "bank account",
  "102": "database", "103": "driver licence", "104": "outdoor licence", "105": "membership", "106": "passport",
  "107": "reward program", "108": "social security number", "109": "wireless router", "110": "server",
  "111": "email account", "112": "API credential", "113": "medical record", "114": "SSH key", "115": "crypto wallet",
};

/**
 * One readable value of a 1PUX section field ({concealed: "…"}, {string: "…"}, {totp: "…"},
 * {date: unix seconds}, {monthYear: 202712}, {address: {…}}, …). `lost` names what cannot come
 * along (an attached file, a link to another item).
 */
function opValue(v: Record<string, unknown> | undefined): { text: string; totp: boolean; lost?: string } {
  if (!v) return { text: "", totp: false };
  if (typeof v.totp === "string") return { text: v.totp, totp: true };
  if (typeof v.date === "number") return { text: v.date ? new Date(v.date * 1000).toISOString().slice(0, 10) : "", totp: false };
  if (typeof v.monthYear === "number") {
    const m = String(v.monthYear);
    return { text: m.length === 6 ? `${m.slice(0, 4)}/${m.slice(4)}` : m, totp: false };
  }
  const obj = (k: string) => (v[k] && typeof v[k] === "object" ? (v[k] as Record<string, unknown>) : null);
  const addr = obj("address");
  if (addr) {
    const parts = [addr.street, addr.city, addr.state, addr.zip, typeof addr.country === "string" ? addr.country.toUpperCase() : ""].map(str).filter((x) => x.trim());
    return { text: parts.join(", "), totp: false };
  }
  const file = obj("file");
  if (file) return { text: "", totp: false, lost: `the attached file "${str(file.fileName) || "file"}" is not in the 1PUX data; download it from 1Password and attach it again` };
  if (typeof v.reference === "string") return { text: "", totp: false, lost: "a link to another 1Password item cannot be kept" };
  const ssh = obj("sshKey");
  if (ssh && typeof ssh.privateKey === "string") return { text: ssh.privateKey, totp: false };
  const mail = obj("email");
  if (mail && typeof mail.email_address === "string") return { text: mail.email_address, totp: false };
  // concealed, string, email, url, phone, menu, gender, creditCardNumber, creditCardType, …
  for (const x of Object.values(v)) {
    if (typeof x === "string") return { text: x, totp: false };
    if (typeof x === "number") return { text: String(x), totp: false };
  }
  return { text: "", totp: false };
}

type OpDetails = NonNullable<OpItem["details"]>;

/** Every section field with its readable value; `lost` is told about what cannot come along. */
function opFields(d: OpDetails, lost: (reason: string) => void) {
  const out: { id: string; title: string; raw: Record<string, unknown> | undefined; text: string }[] = [];
  for (const s of d.sections ?? []) {
    for (const f of s?.fields ?? []) {
      const v = opValue(f?.value);
      if (v.lost) lost(v.lost);
      out.push({ id: str(f?.id), title: str(f?.title) || str(f?.id) || "field", raw: f?.value, text: v.text });
    }
  }
  return out;
}

/** 1Password Credit Card (002) → card item; fields other than holder, number, CVC and expiry go into notes. */
function opCard(title: string, d: OpDetails, lost: (reason: string) => void, tail: string[]): ItemBody | null {
  const f: Record<string, string> = { card_holder: "", card_number: "", card_expiry: "", card_cvc: "" };
  const extra: string[] = [];
  for (const x of opFields(d, lost)) {
    if (x.id === "cardholder" && !f.card_holder) f.card_holder = x.text;
    else if (x.id === "ccnum" && !f.card_number) f.card_number = x.text;
    else if (x.id === "cvv" && !f.card_cvc) f.card_cvc = x.text;
    else if (x.id === "expiry" && !f.card_expiry && typeof x.raw?.monthYear === "number") {
      const m = String(x.raw.monthYear);
      f.card_expiry = m.length === 6 ? cardExpiry(m.slice(4), m.slice(0, 4)) : "";
      if (!f.card_expiry) extra.push(`${x.title}: ${x.text}`);
    } else if (x.text.trim()) extra.push(`${x.title}: ${x.text}`);
  }
  return makeKindBody("card", title, f, joinNotes(str(d.notesPlain), extra.join("\n"), ...tail));
}

/** 1Password Identity (004) → address item (name, address, phone, email); the rest goes into notes. */
function opIdentity(title: string, d: OpDetails, lost: (reason: string) => void, tail: string[]): ItemBody | null {
  const f: Record<string, string> = { full_name: "", address1: "", city: "", region: "", postal_code: "", country: "", phone: "", email: "" };
  const name: Record<string, string> = {};
  const extra: string[] = [];
  for (const x of opFields(d, lost)) {
    const addr = x.raw?.address && typeof x.raw.address === "object" ? (x.raw.address as Record<string, unknown>) : null;
    if ((x.id === "firstname" || x.id === "initial" || x.id === "lastname") && !name[x.id]) name[x.id] = x.text.trim();
    else if (addr && !f.address1 && !f.city) {
      f.address1 = str(addr.street);
      f.city = str(addr.city);
      f.region = str(addr.state);
      f.postal_code = str(addr.zip);
      f.country = str(addr.country).toUpperCase();
    } else if (/phone$/.test(x.id) && !f.phone && x.text.trim()) f.phone = x.text;
    else if (x.id === "email" && !f.email && x.text.trim()) f.email = x.text;
    else if (x.text.trim()) extra.push(`${x.title}: ${x.text}`);
  }
  f.full_name = [name.firstname, name.initial, name.lastname].filter(Boolean).join(" ");
  return makeKindBody("address", title, f, joinNotes(str(d.notesPlain), extra.join("\n"), ...tail));
}

function read1pux(j: unknown): ImportResult {
  const accounts = (j as { accounts?: unknown })?.accounts;
  if (!Array.isArray(accounts)) throw new Error("unrecognised 1Password file (no accounts)");
  const items: ExportItem[] = [];
  const skipped: ImportProblem[] = [];
  const partial: ImportProblem[] = [];
  type OpVault = { attrs?: { name?: string }; items?: OpItem[] };
  const vaults = accounts.flatMap((acc) => ((acc?.vaults ?? []) as OpVault[]).filter((v) => v && (v.items ?? []).length));
  // With more than one vault in the file, each item says which one it came from (they become one vault here).
  const nameVaults = vaults.length > 1;
  let n = 0;
  for (const acc of accounts) {
    for (const vault of (acc?.vaults ?? []) as OpVault[]) {
      for (const it of vault?.items ?? []) {
        n++;
        const title = str(it?.overview?.title);
        const where = `item ${n}${title ? ` (${title})` : ""}`;
        const mine: ImportProblem[] = [];
        const lost = (reason: string) => mine.push({ where, reason });
        if (!it || typeof it !== "object") {
          skipped.push({ where, reason: "malformed item" });
          continue;
        }
        if (it.trashed || it.state === "trashed" || it.state === "deleted") {
          skipped.push({ where, reason: "the item is in 1Password's trash" });
          continue;
        }
        const cat = str(it.categoryUuid);
        if (!OP_SUPPORTED.has(cat)) {
          skipped.push({ where, reason: `1Password ${OP_NAMES[cat] ?? `category ${cat || "?"}`} items are not supported yet` });
          continue;
        }
        const d = it.details ?? {};
        const urls = [str(it.overview?.url), ...(it.overview?.urls ?? []).map((u) => str(u?.url))].filter(Boolean);
        const uniq = [...new Set(urls)];
        const tags = (Array.isArray(it.overview?.tags) ? it.overview!.tags! : []).map(str).filter(Boolean);
        const tail = [
          otherUrls(uniq),
          tags.length ? `Tags: ${tags.join(", ")}` : "",
          nameVaults && str(vault?.attrs?.name) ? `1Password vault: ${str(vault.attrs!.name)}` : "",
          it.state === "archived" ? "(archived in 1Password)" : "",
        ];
        if (cat === "002" || cat === "004") {
          const body = cat === "002" ? opCard(title, d, lost, tail) : opIdentity(title, d, lost, tail);
          if (!body) skipped.push({ where, reason: "the item is empty" });
          else {
            items.push({ body });
            partial.push(...mine);
          }
          continue;
        }
        const login = d.loginFields ?? [];
        const by = (des: string) => str(login.find((f) => f?.designation === des)?.value);
        // Login form fields other than the username and password (a PIN, a member number…); buttons carry nothing.
        const extra: string[] = login
          .filter((f) => f && f.designation !== "username" && f.designation !== "password" && f.fieldType !== "B" && str(f.value).trim())
          .map((f) => `${str(f.name) || "field"}: ${str(f.value)}`);
        let totp = "";
        for (const s of d.sections ?? []) {
          for (const f of s?.fields ?? []) {
            const v = opValue(f?.value);
            if (v.lost) lost(v.lost);
            if (!v.text) continue;
            if (v.totp && !totp) totp = v.text;
            else extra.push(`${str(f?.title) || str(f?.id) || "field"}: ${v.text}`);
          }
        }
        if (d.passkey) lost("the passkey stays in 1Password (passkeys are not part of its export); sign in with the password, then add a new passkey");
        const body = makeBody(
          {
            title,
            url: uniq[0],
            username: by("username"),
            password: by("password") || str(d.password),
            totp,
            notes: joinNotes(
              str(d.notesPlain),
              extra.join("\n"),
              ...tail,
            ),
          },
          lost,
        );
        if (!body) skipped.push({ where, reason: "the item is empty" });
        else {
          items.push({ body });
          partial.push(...mine);
        }
      }
    }
  }
  return { source: "1password-1pux", items, skipped, partial };
}

// ---------- zip (just enough to read one entry of a 1PUX file) ----------

const isZip = (b: Uint8Array) => b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;

/** Finds an entry through the central directory and returns its bytes (stored or deflate). */
export async function unzipEntry(zip: Uint8Array, match: (name: string) => boolean): Promise<Uint8Array | null> {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  // end of central directory: signature 0x06054b50 within the last 64 KiB + 22 bytes
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("the zip file is damaged (no central directory)");
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const dec = new TextDecoder();
  for (let k = 0; k < count; k++) {
    if (p + 46 > zip.length || dv.getUint32(p, true) !== 0x02014b50) throw new Error("the zip file is damaged");
    const method = dv.getUint16(p + 10, true);
    const csize = dv.getUint32(p + 20, true);
    const usize = dv.getUint32(p + 24, true);
    const nlen = dv.getUint16(p + 28, true);
    const xlen = dv.getUint16(p + 30, true);
    const clen = dv.getUint16(p + 32, true);
    const local = dv.getUint32(p + 42, true);
    const name = dec.decode(zip.subarray(p + 46, p + 46 + nlen));
    p += 46 + nlen + xlen + clen;
    if (!match(name)) continue;
    if (csize === 0xffffffff || usize === 0xffffffff) throw new Error("zip64 files are not supported");
    if (usize > IMPORT_MAX_BYTES) throw new Error("the file is too large to import");
    if (dv.getUint32(local, true) !== 0x04034b50) throw new Error("the zip file is damaged");
    const start = local + 30 + dv.getUint16(local + 26, true) + dv.getUint16(local + 28, true);
    const data = zip.subarray(start, start + csize);
    if (method === 0) return data.slice();
    if (method !== 8) throw new Error(`zip compression method ${method} is not supported`);
    return inflateRaw(data, usize);
  }
  return null;
}

async function inflateRaw(data: Uint8Array, expected: number): Promise<Uint8Array> {
  const stream = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > IMPORT_MAX_BYTES || total > expected) {
      await reader.cancel();
      throw new Error("the zip entry is larger than it claims");
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const part of parts) {
    out.set(part, o);
    o += part.byteLength;
  }
  return out;
}

// ---------- duplicates ----------

/** What to do with an imported item whose URL and username match an item already there. */
export type DuplicateMode = "skip" | "replace" | "keep";

export const DUPLICATE_MODES: { value: DuplicateMode; label: string }[] = [
  { value: "skip", label: "Skip it (keep the item already there)" },
  { value: "replace", label: "Replace the item already there" },
  { value: "keep", label: "Keep both" },
];

/** Normalised URL for duplicate checks: lower-case host without "www.", path without a trailing "/", no query or fragment. */
export function normalizeUrl(url: string): string {
  const u = url.trim();
  if (!u) return "";
  try {
    const p = new URL(/^[a-z][a-z0-9+.-]*:/i.test(u) ? u : `https://${u}`);
    const host = p.hostname.toLowerCase().replace(/^www\./, "");
    const port = p.port ? `:${p.port}` : "";
    return `${p.protocol === "http:" ? "https:" : p.protocol}//${host}${port}${trimTrailing(p.pathname, "/")}`;
  } catch {
    return trimTrailing(u.toLowerCase(), "/");
  }
}

/**
 * Duplicate key "site|username", or null for items without a URL (never treated as duplicates).
 * The site is the normalised origin without the path: Chrome and Edge export the page the
 * login was saved on (https://shop.example/login) while Firefox exports the origin only
 * (https://shop.example), so comparing paths would miss the same login from two browsers.
 */
export function duplicateKey(b: { url?: unknown; username?: unknown }): string | null {
  const full = normalizeUrl(typeof b.url === "string" ? b.url : "");
  if (!full) return null;
  const url = /^[a-z][a-z0-9+.-]*:\/\/[^/]+/i.exec(full)?.[0] ?? full;
  return `${url}|${(typeof b.username === "string" ? b.username : "").trim().toLowerCase()}`;
}

export interface ExistingItem {
  vault_id: string;
  id: string;
  revision: number;
  body: ItemBody;
}

export interface ImportPlan {
  add: ItemBody[];
  replace: { vault_id: string; id: string; revision: number; body: ItemBody }[];
  /** imported items left out because they duplicate an item (already there, or earlier in the file) */
  duplicates: number;
}

/**
 * Decides, for each imported item, whether it is added, replaces an item
 * already in the target vault, or is skipped. Duplicates inside the file are
 * handled the same way ("replace": the later row wins). A replaced item keeps
 * its email alias binding.
 */
export function planImport(incoming: ExportItem[], existing: ExistingItem[], mode: DuplicateMode): ImportPlan {
  const plan: ImportPlan = { add: [], replace: [], duplicates: 0 };
  if (mode === "keep") {
    plan.add = incoming.map((i) => i.body);
    return plan;
  }
  const there = new Map<string, ExistingItem>();
  for (const e of existing) {
    const k = duplicateKey(e.body);
    if (k && !there.has(k)) there.set(k, e);
  }
  const replaceAt = new Map<string, number>();
  const addAt = new Map<string, number>();
  for (const { body } of incoming) {
    const k = duplicateKey(body);
    if (!k) {
      plan.add.push(body);
      continue;
    }
    const old = there.get(k);
    if (mode === "skip") {
      if (old || addAt.has(k)) {
        plan.duplicates++;
        continue;
      }
      addAt.set(k, plan.add.length);
      plan.add.push(body);
      continue;
    }
    // replace
    if (old) {
      const keep: ItemBody = { ...body };
      if (old.body.alias !== undefined) keep.alias = old.body.alias;
      if (old.body.alias_nonce !== undefined) keep.alias_nonce = old.body.alias_nonce;
      const at = replaceAt.get(k);
      if (at !== undefined) {
        plan.replace[at].body = keep;
        plan.duplicates++;
      } else {
        replaceAt.set(k, plan.replace.length);
        plan.replace.push({ vault_id: old.vault_id, id: old.id, revision: old.revision, body: keep });
      }
      continue;
    }
    const at = addAt.get(k);
    if (at !== undefined) {
      plan.add[at] = body;
      plan.duplicates++;
    } else {
      addAt.set(k, plan.add.length);
      plan.add.push(body);
    }
  }
  return plan;
}
