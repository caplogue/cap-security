// Developer secrets (v0.21): an item of kind "env" holds environment variables
// as .env text (env_vars, secret). The CLI hands them to a program (cap run),
// fills templates (cap inject) and prints single values (cap read) through
// references of the form cap://<item>/<field>, so that secrets stay out of
// source code, shell history and files on disk.
//
// - <item> is an item id, "<vault>/<id>", or the item's title (percent-encode
//   "/" and spaces in a title, or use the id)
// - <field> is a body field (password, username, url, notes, …), "otp" for the
//   current two-step code, or the name of a variable in an "env" item
import type { ItemBody } from "./client.ts";
import { itemKey } from "./items.ts";
import { totpCode } from "./totp.ts";

export interface EnvVar {
  key: string;
  value: string;
}

/** POSIX-style variable names: what every shell and runtime accepts. */
export const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export class EnvTextError extends Error {
  readonly line: number;
  constructor(line: number, message: string) {
    super(`line ${line}: ${message}`);
    this.line = line;
  }
}

const UNESCAPE: Record<string, string> = { n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\", $: "$" };

/**
 * Parse .env text: KEY=VALUE per line, "# comments", blank lines, an optional
 * "export " prefix, 'single quotes' (as written), "double quotes" (\n \t \" \\
 * escapes, may span lines). Unquoted values are trimmed and end at " #".
 * A name given twice keeps its last value (as dotenv and docker do).
 */
export function parseEnvText(text: string): EnvVar[] {
  const lines = text.replace(/^﻿/, "").split(/\r?\n/);
  const out = new Map<string, string>();
  for (let i = 0; i < lines.length; i++) {
    const no = i + 1;
    let line = lines[i]!.trim();
    if (!line || line.startsWith("#")) continue;
    if (/^export\s+/.test(line)) line = line.replace(/^export\s+/, "");
    const eq = line.indexOf("=");
    if (eq < 0) throw new EnvTextError(no, "expected NAME=value");
    const key = line.slice(0, eq).trim();
    if (!ENV_NAME.test(key)) throw new EnvTextError(no, `"${key}" is not a variable name (letters, digits and _, not starting with a digit)`);
    let rest = line.slice(eq + 1).replace(/^[ \t]+/, "");
    let value: string;
    if (rest.startsWith("'")) {
      const end = rest.indexOf("'", 1);
      if (end < 0) throw new EnvTextError(no, "a quote ' is not closed");
      value = rest.slice(1, end);
      if (rest.slice(end + 1).trim() && !rest.slice(end + 1).trim().startsWith("#")) throw new EnvTextError(no, "text after the closing quote");
    } else if (rest.startsWith('"')) {
      // may continue on the next lines until an unescaped closing quote
      let buf = "";
      let j = 1;
      let closed = false;
      for (;;) {
        for (; j < rest.length; j++) {
          const c = rest[j]!;
          if (c === "\\" && j + 1 < rest.length) {
            const n = rest[++j]!;
            buf += UNESCAPE[n] ?? "\\" + n;
          } else if (c === '"') {
            closed = true;
            break;
          } else buf += c;
        }
        if (closed) break;
        if (i + 1 >= lines.length) throw new EnvTextError(no, 'a quote " is not closed');
        buf += "\n";
        rest = lines[++i]!;
        j = 0;
      }
      const after = rest.slice(j + 1).trim();
      if (after && !after.startsWith("#")) throw new EnvTextError(i + 1, "text after the closing quote");
      value = buf;
    } else {
      const hash = rest.search(/\s#/);
      value = (hash >= 0 ? rest.slice(0, hash) : rest).trim();
    }
    out.delete(key); // keep the order of the last definition
    out.set(key, value);
  }
  return [...out].map(([key, value]) => ({ key, value }));
}

/** .env text that parseEnvText reads back to the same variables. */
export function formatEnvText(vars: readonly EnvVar[]): string {
  return vars
    .map(({ key, value }) => {
      if (!ENV_NAME.test(key)) throw new Error(`"${key}" is not a variable name`);
      if (/^[A-Za-z0-9_.,:/@+=%~-]*$/.test(value)) return `${key}=${value}`;
      const q = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t");
      return `${key}="${q}"`;
    })
    .join("\n");
}

/** Set (add or replace) and remove variables, keeping the others in order. */
export function editEnvText(text: string, set: readonly EnvVar[], unset: readonly string[] = []): string {
  const vars = parseEnvText(text).filter((v) => !unset.includes(v.key));
  for (const s of set) {
    const at = vars.findIndex((v) => v.key === s.key);
    if (at >= 0) vars[at] = s;
    else vars.push(s);
  }
  return formatEnvText(vars);
}

/** "NAME=value" from the command line. */
export function parseAssignment(s: string): EnvVar {
  const eq = s.indexOf("=");
  const key = eq < 0 ? s : s.slice(0, eq);
  if (eq < 0 || !ENV_NAME.test(key)) throw new Error(`expected NAME=value, got "${s}"`);
  return { key, value: s.slice(eq + 1) };
}

export interface CapRef {
  item: string;
  field: string;
}

/** A whole reference cap://<item>/<field> (the field is the last part). */
export const CAP_REF = /^cap:\/\/(.+)\/([^/]+)$/;

export function parseCapRef(ref: string): CapRef {
  const m = CAP_REF.exec(ref.trim());
  if (!m) throw new Error(`"${ref}" is not a reference (cap://<item>/<field>)`);
  let item: string;
  let field: string;
  try {
    item = decodeURIComponent(m[1]!);
    field = decodeURIComponent(m[2]!);
  } catch {
    throw new Error(`"${ref}" has a broken %-escape`);
  }
  return { item, field };
}

interface RefItem {
  vault_id: string;
  id: string;
  body?: ItemBody | null;
  deleted?: boolean;
}

/** The item a reference names: by id, by "<vault>/<id>", else by title (exactly one). */
export function findRefItem<T extends RefItem>(items: readonly T[], name: string, personalVaultId: string | null): T {
  const live = items.filter((i) => !i.deleted && i.body);
  const byId = live.find((i) => itemKey(i) === name || (i.vault_id === personalVaultId && i.id === name));
  if (byId) return byId;
  const byTitle = live.filter((i) => i.body!.title === name);
  if (byTitle.length === 1) return byTitle[0]!;
  const loose = byTitle.length ? byTitle : live.filter((i) => i.body!.title.toLowerCase() === name.toLowerCase());
  if (loose.length === 1) return loose[0]!;
  if (loose.length > 1) throw new Error(`${loose.length} items are titled "${name}": use the id (cap ls) in the reference`);
  throw new Error(`no item "${name}"`);
}

/** The value a reference points at. Never returns "" silently for a missing field: it throws. */
export async function resolveCapRef<T extends RefItem>(items: readonly T[], ref: string, personalVaultId: string | null, now = Date.now()): Promise<string> {
  const { item, field } = parseCapRef(ref);
  const it = findRefItem(items, item, personalVaultId);
  const b = it.body as Record<string, unknown>;
  if (field === "otp") {
    if (typeof b.totp !== "string" || !b.totp) throw new Error(`${ref}: the item has no two-step secret`);
    return (await totpCode(b.totp, now)).code;
  }
  if (b.kind === "env" && typeof b.env_vars === "string" && ENV_NAME.test(field)) {
    const v = parseEnvText(b.env_vars).find((x) => x.key === field);
    if (v) return v.value;
  }
  const v = b[field];
  if (field !== "kind" && field !== "attachments" && typeof v === "string" && v !== "") return v;
  throw new Error(`${ref}: the item has no field "${field}"`);
}

/** {{ cap://<item>/<field> }} anywhere in a template. */
export const CAP_TEMPLATE = /\{\{\s*(cap:\/\/[^\s{}]+)\s*\}\}/g;

/** Fill every {{ cap://… }} in a template; one unknown reference fails the whole template. */
export async function injectCapRefs(template: string, resolve: (ref: string) => Promise<string>): Promise<string> {
  const refs = [...new Set([...template.matchAll(CAP_TEMPLATE)].map((m) => m[1]!))];
  const values = new Map<string, string>();
  for (const r of refs) values.set(r, await resolve(r));
  return template.replace(CAP_TEMPLATE, (_, r: string) => values.get(r)!);
}

/** The variable names of an env item (never the values), "" when it does not parse. */
export function envSummary(text: string): string {
  try {
    const s = parseEnvText(text).map((v) => v.key).join(", ");
    return s.length > 60 ? s.slice(0, 59) + "…" : s;
  } catch {
    return "";
  }
}
