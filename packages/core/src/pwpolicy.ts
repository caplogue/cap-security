// Master password policy at sign-up and recovery (ASVS V6.2.4, V6.2.11, V6.2.12).
//
// 1. Length: at least MIN_MASTER_LENGTH characters.
// 2. Common: the password (or its core: trailing digits/symbols cut, leetspeak undone) is one of the
//    5,000 most common passwords (common-passwords.ts).
// 3. Context: the password is context words (CONTEXT_WORDS in docs/THREAT_MODEL.md, plus the account's
//    own email) padded with digits, symbols or under 4 other letters, e.g. "capsecurity2026".
// 4. Breached: HIBP Pwned Passwords by k-anonymity (audit.ts checkPwned; only 5 hex chars of the SHA-1
//    leave the device). A lookup that fails does not block (offline / Tor / HIBP down): the caller warns
//    and goes on, so the check never locks anyone out of sign-up or recovery.
//
// Checks 1–3 run locally and synchronously; check 4 is async and separate (checkMasterPasswordBreached).

import { COMMON_PASSWORDS_TEXT } from "./common-passwords.ts";
import { checkPwned } from "./audit.ts";

export const MIN_MASTER_LENGTH = 12;

/** Documented in docs/THREAT_MODEL.md ("Context-specific words"). Keep the two in step. */
export const CONTEXT_WORDS = [
  "capsecurity",
  "cap",
  "security",
  "caplogue",
  "caplog",
  "capvault",
  "vault",
  "master",
  "masterpassword",
  "password",
  "passwd",
  "recovery",
  "login",
  "signin",
  "account",
  "admin",
] as const;

let common: Set<string> | null = null;
function commonSet(): Set<string> {
  return (common ??= new Set(COMMON_PASSWORDS_TEXT.split("\n")));
}

const LEET: Record<string, string> = { "@": "a", "4": "a", "0": "o", "1": "i", "!": "i", "3": "e", "$": "s", "5": "s", "7": "t" };

const CUT_CH = /^[\d\s\p{P}\p{S}]$/u;
/** s.replace(/[\d\s\p{P}\p{S}]+$/u, "") in one pass from the end, by code point (ASVS V1.3.12). */
export function trimTrailingCut(s: string): string {
  const cps = Array.from(s);
  let n = cps.length;
  while (n > 0 && CUT_CH.test(cps[n - 1]!)) n--;
  return n === cps.length ? s : cps.slice(0, n).join("");
}

/** Lowercase, then cut leading/trailing digits, spaces and symbols, then undo leetspeak inside. */
function core(pw: string): string {
  const cut = trimTrailingCut(pw.toLowerCase().replace(/^[\d\s\p{P}\p{S}]+/u, ""));
  return cut.replace(/[@40!13$57]/g, (c) => LEET[c] ?? c);
}

/** The account's own words: the part of the email before @ and each label of its domain (3+ letters). */
export function emailWords(email = ""): string[] {
  const [local = "", domain = ""] = email.toLowerCase().split("@");
  return [local, ...local.split(/[._+-]/), ...domain.split(".").slice(0, -1)].filter((w) => w.length >= 3);
}

export type MasterPasswordProblem = "short" | "common" | "context";

/** Local checks (no network). null = acceptable so far; still run checkMasterPasswordBreached. */
export function masterPasswordProblem(pw: string, email = ""): MasterPasswordProblem | null {
  if (pw.length < MIN_MASTER_LENGTH) return "short";
  const set = commonSet();
  const lower = pw.toLowerCase();
  const c = core(pw);
  if (set.has(lower) || (c && set.has(c))) return "common";
  // context: remove every context word; if nothing but digits / symbols / spaces is left, refuse.
  // Tried on the password as typed and with leetspeak undone ("c@ps3curity" as well as "capsecurity2026").
  const words = [...CONTEXT_WORDS, ...emailWords(email)].sort((a, b) => b.length - a.length);
  for (const variant of [lower, lower.replace(/[@40!13$57]/g, (ch) => LEET[ch] ?? ch)]) {
    let rest = variant;
    let hit = false;
    for (const w of words) {
      if (rest.includes(w)) {
        hit = true;
        rest = rest.split(w).join("");
      }
    }
    if (!hit) continue;
    const letters = rest.replace(/[\d\s\p{P}\p{S}]+/gu, "");
    // only padding left, under 4 letters besides the context words ("my-vault-password-1"),
    // or a common password wrapped in context words ("caplogue-dragon-1")
    if ([...letters].length < 4 || set.has(letters)) return "context";
  }
  return null;
}

export function masterPasswordMessage(p: MasterPasswordProblem): string {
  if (p === "short") return `Use at least ${MIN_MASTER_LENGTH} characters.`;
  if (p === "common") return "This password is on the list of the most common passwords. Choose another one.";
  return "This password is built from easy-to-guess words (the service name or your email). Choose another one.";
}

export const BREACHED_MESSAGE = "This password has appeared in a data breach. Choose another one.";

/**
 * HIBP k-anonymity check. "breached" blocks; "unknown" (lookup failed) does not: the caller warns
 * and continues, because sign-up and recovery must work offline and over Tor.
 */
export async function checkMasterPasswordBreached(pw: string, fetchFn: typeof fetch = fetch): Promise<"breached" | "clean" | "unknown"> {
  const r = (await checkPwned([pw], fetchFn)).get(pw);
  if (!r || r.status === "unknown") return "unknown";
  return r.status === "leaked" ? "breached" : "clean";
}
