// Local MCP audit log (~/.cap/audit.log) as a hash chain (audit T-31).
//
//   <ISO time>\t<kind>\titem=<id>\tfield=<field>\tprev=<hex>\thash=<hex>
//   hash = SHA-256( prev ∥ "\n" ∥ <the line up to, not including, "\tprev=">)
//
// The first chained line has prev = 64 zeros. Changing, removing or reordering a
// line in the middle breaks the chain from there on. Lines written before the
// chain existed (no prev/hash) may only come before the first chained line; they
// are counted as "legacy" and do not fail verify(). Cutting lines off the END is
// not detectable from the file alone (nothing comes after them).
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export const AUDIT_FILE = "audit.log";
export const GENESIS = "0".repeat(64);
const CHAINED = /^(.*)\tprev=([0-9a-f]{64})\thash=([0-9a-f]{64})$/;

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hashOf = (prev: string, body: string) => sha256(`${prev}\n${body}`);

function readLines(capDir: string): string[] {
  try {
    return readFileSync(join(capDir, AUDIT_FILE), "utf8").split("\n").filter((l) => l !== "");
  } catch {
    return [];
  }
}

/** Appends one event. Field values must not contain tabs or newlines (they are ids and field names). */
export function append(capDir: string, fields: { time: string; kind: string; item: string; field: string }): void {
  for (const v of Object.values(fields)) if (/[\t\r\n]/.test(v)) throw new Error("audit field contains a tab or newline");
  const body = `${fields.time}\t${fields.kind}\titem=${fields.item}\tfield=${fields.field}`;
  let prev = GENESIS;
  const lines = readLines(capDir);
  for (let i = lines.length - 1; i >= 0; i--) {
    const m = CHAINED.exec(lines[i]!);
    if (m) {
      prev = m[3]!;
      break;
    }
  }
  mkdirSync(capDir, { recursive: true, mode: 0o700 });
  appendFileSync(join(capDir, AUDIT_FILE), `${body}\tprev=${prev}\thash=${hashOf(prev, body)}\n`, { mode: 0o600 });
}

export type VerifyResult =
  | { ok: true; chained: number; legacy: number }
  | { ok: false; chained: number; legacy: number; line: number; reason: string };

/** Checks the whole chain. `line` is 1-based. */
export function verify(capDir: string): VerifyResult {
  const lines = readLines(capDir);
  let legacy = 0;
  let chained = 0;
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    const m = CHAINED.exec(lines[i]!);
    const fail = (reason: string): VerifyResult => ({ ok: false, chained, legacy, line: i + 1, reason });
    if (!m) {
      if (chained > 0) return fail("a line without a hash after the chain started (inserted or edited)");
      legacy++;
      continue;
    }
    const [, body, p, h] = m;
    if (p !== prev) return fail("prev does not match the line before (a line was removed, inserted or moved)");
    if (hashOf(p!, body!) !== h) return fail("hash does not match the line (the line was changed)");
    prev = h!;
    chained++;
  }
  return { ok: true, chained, legacy };
}
