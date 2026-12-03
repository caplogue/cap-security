// Folders (v0.32): one optional folder name per item, kept in the item body (so
// it is encrypted with the rest of the item and the server never sees it).
// Bitwarden's folders come along on import; CSV export writes the folder column.
import type { ItemBody } from "./client.ts";

export const FOLDER_MAX = 100;

/** A folder name as stored: trimmed, inner runs of spaces folded, at most FOLDER_MAX characters; "" means none. */
export function cleanFolder(name: unknown): string {
  if (typeof name !== "string") return "";
  return [...name.replace(/\s+/g, " ").trim()].slice(0, FOLDER_MAX).join("").trim();
}

/** The item's folder ("" when it has none). */
export function folderOf(body: ItemBody | null | undefined): string {
  return cleanFolder(body?.folder);
}

/** The body with its folder set (or removed when the name is empty). */
export function withFolder(body: ItemBody, name: unknown): ItemBody {
  const f = cleanFolder(name);
  const out: ItemBody = { ...body };
  if (f) out.folder = f;
  else delete out.folder;
  return out;
}

/** The distinct folder names in use, sorted for people (case-insensitive, numbers in order). */
export function folderNames(bodies: Iterable<ItemBody | null | undefined>): string[] {
  const seen = new Map<string, string>();
  for (const b of bodies) {
    const f = folderOf(b);
    if (f && !seen.has(f.toLowerCase())) seen.set(f.toLowerCase(), f);
  }
  return [...seen.values()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" }));
}
