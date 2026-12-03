// Password audit (v0.10): leaked (HIBP Pwned Passwords, k-anonymity), reused and weak.
//
// Only the first 5 hex characters of the password's SHA-1 leave the device
// (GET https://api.pwnedpasswords.com/range/<prefix>, with "Add-Padding" so the
// response size does not hint at the prefix). The suffix is matched locally.
// The query runs on the client; the server never relays it.
// A lookup that fails is reported as "unknown", never as safe.

import { toHex } from "./encoding.ts";

export const PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range/";

export async function sha1Hex(text: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return toHex(new Uint8Array(d)).toUpperCase();
}

/** Parses a range response ("SUFFIX:COUNT" lines); padding rows have count 0. */
export function parseRange(body: string): Map<string, number> {
  const m = new Map<string, number>();
  for (const line of body.split(/\r?\n/)) {
    const [suffix, count] = line.trim().split(":");
    if (suffix && count && /^[0-9A-F]{35}$/i.test(suffix)) m.set(suffix.toUpperCase(), Number(count) || 0);
  }
  return m;
}

export type PwnedResult = { status: "leaked"; count: number } | { status: "clean" } | { status: "unknown"; error: string };

/**
 * Looks passwords up by k-anonymity. One request per distinct 5-character prefix.
 * `fetchFn` is injectable so tests can see exactly what would leave the device.
 */
export async function checkPwned(passwords: string[], fetchFn: typeof fetch = fetch): Promise<Map<string, PwnedResult>> {
  const hashes = new Map<string, string>();
  for (const p of new Set(passwords)) if (p) hashes.set(p, await sha1Hex(p));
  const byPrefix = new Map<string, string[]>();
  for (const [p, h] of hashes) byPrefix.set(h.slice(0, 5), [...(byPrefix.get(h.slice(0, 5)) ?? []), p]);
  const out = new Map<string, PwnedResult>();
  for (const [prefix, ps] of byPrefix) {
    let range: Map<string, number> | null = null;
    let error = "";
    try {
      const r = await fetchFn(PWNED_RANGE_URL + prefix, { headers: { "Add-Padding": "true" } });
      if (r.ok) range = parseRange(await r.text());
      else error = `HTTP ${r.status}`;
    } catch (e) {
      error = String((e as Error)?.message ?? e);
    }
    for (const p of ps) {
      if (!range) {
        out.set(p, { status: "unknown", error });
        continue;
      }
      const n = range.get(hashes.get(p)!.slice(5)) ?? 0;
      out.set(p, n > 0 ? { status: "leaked", count: n } : { status: "clean" });
    }
  }
  return out;
}

/** Rough strength: weak when short, or made of too few kinds of characters for its length. */
export function isWeak(p: string): boolean {
  if (p.length < 10) return true;
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(p)).length;
  if (p.length < 14 && kinds < 3) return true;
  if (/^(.)\1+$/.test(p) || /^(?:0123456789|1234567890|abcdefghij|qwertyuiop)/i.test(p)) return true;
  return false;
}

export interface AuditItem {
  id: string;
  title: string;
  password?: string;
}

export interface AuditRow {
  id: string;
  title: string;
  leaked: PwnedResult;
  /** ids of other items with the same password */
  reusedWith: string[];
  weak: boolean;
}

/** The report: every item with a password, problems first (leaked, unknown, reused, weak). */
export async function auditPasswords(items: AuditItem[], fetchFn: typeof fetch = fetch): Promise<AuditRow[]> {
  const withPw = items.filter((i) => typeof i.password === "string" && i.password !== "");
  const pwned = await checkPwned(withPw.map((i) => i.password!), fetchFn);
  const byPw = new Map<string, string[]>();
  for (const i of withPw) byPw.set(i.password!, [...(byPw.get(i.password!) ?? []), i.id]);
  const rows = withPw.map((i) => ({
    id: i.id,
    title: i.title,
    leaked: pwned.get(i.password!)!,
    reusedWith: byPw.get(i.password!)!.filter((x) => x !== i.id),
    weak: isWeak(i.password!),
  }));
  const rank = (r: AuditRow) =>
    (r.leaked.status === "leaked" ? 0 : r.leaked.status === "unknown" ? 1 : 2) * 4 + (r.reusedWith.length ? 0 : 2) + (r.weak ? 0 : 1);
  return rows.sort((a, b) => rank(a) - rank(b) || a.title.localeCompare(b.title));
}

/** Label for one row. Never says "safe" when the leak check did not complete. */
export function auditLabel(r: AuditRow): string[] {
  const out: string[] = [];
  if (r.leaked.status === "leaked") out.push(`leaked (${r.leaked.count.toLocaleString("en")} times)`);
  if (r.leaked.status === "unknown") out.push("leak check: unknown");
  if (r.reusedWith.length) out.push(`reused (${r.reusedWith.length + 1} items)`);
  if (r.weak) out.push("weak");
  if (!out.length) out.push("no problems found");
  return out;
}
