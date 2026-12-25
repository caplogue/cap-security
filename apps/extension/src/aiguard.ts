// AI guard (#2905, the second week of #2864): before text is pasted or dropped into the
// prompt of an AI chat, look for phone numbers, emails, keys, My Number… with
// @cap/core/redact and offer to paste it with placeholders ([電話1]) instead.
//
// No new permission in the manifest: the watcher is registered at run time with
// scripting.registerContentScripts, only while the setting is on (default off) and only
// for the AI sites of the table below that the browser has granted (the options page asks
// for exactly these origins when the person turns it on). Refused or revoked = nothing is
// watched anywhere.
//
// Nothing leaves the device: the page script reads the clipboard text in the paste event,
// redacts it in the page's isolated world and inserts the result. The only thing it asks
// the background for is the vault's words (usernames and names), while the vault is open.
import type { ItemBody, VaultItem } from "@cap/core";
import { type RegisteredScript, ext } from "./ext.ts";

/** storage.local key: true turns the AI guard on. Absent = off (the person opts in). */
export const AIGUARD_KEY = "aiGuard";
/** Port name of the page script's one question (the vault's words). */
export const AIGUARD_PORT = "cap-aiguard";
const ID = "cap-aiguard";

export interface AiSite {
  id: string;
  /** shown in the settings */
  name: string;
  /** match patterns (asked for at run time) */
  origins: readonly string[];
  /** host names the page script recognises */
  hosts: readonly string[];
  /** the prompt box of the site (checked first; any focused textarea or contenteditable also counts) */
  editor: string;
}

/** The one table of AI sites: add a site here and everything else follows. */
export const AI_SITES: readonly AiSite[] = [
  { id: "chatgpt", name: "ChatGPT", origins: ["https://chatgpt.com/*"], hosts: ["chatgpt.com"], editor: "#prompt-textarea, div.ProseMirror[contenteditable='true']" },
  { id: "gemini", name: "Gemini", origins: ["https://gemini.google.com/*"], hosts: ["gemini.google.com"], editor: "rich-textarea .ql-editor, div.ql-editor[contenteditable='true']" },
  { id: "claude", name: "Claude", origins: ["https://claude.ai/*"], hosts: ["claude.ai"], editor: "div.ProseMirror[contenteditable='true']" },
  { id: "copilot", name: "Copilot", origins: ["https://copilot.microsoft.com/*"], hosts: ["copilot.microsoft.com"], editor: "textarea#userInput, textarea" },
];

export const AIGUARD_ORIGINS: readonly string[] = AI_SITES.flatMap((s) => s.origins);

/** The table row of a page's host name (exact match only). */
export function aiSiteOf(host: string): AiSite | null {
  const h = host.toLowerCase();
  return AI_SITES.find((s) => s.hosts.includes(h)) ?? null;
}

/** True when a URL is an https page of one of the AI sites. */
export function isAiPage(url: string): boolean {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && aiSiteOf(u.hostname) !== null;
  } catch {
    return false;
  }
}

/** The script to register: none when off or when the browser grants none of the sites. */
export function aiguardScripts(on: boolean, granted: readonly string[]): RegisteredScript[] {
  const matches = AIGUARD_ORIGINS.filter((o) => granted.includes(o));
  if (!on || !matches.length) return [];
  // top frame only: the prompt box of these sites is in the page itself
  return [{ id: ID, js: ["aiguard-page.js"], matches, runAt: "document_idle", allFrames: false, world: "ISOLATED" }];
}

export async function aiguardSetting(): Promise<boolean> {
  return (await ext.storage.local.get([AIGUARD_KEY]))[AIGUARD_KEY] === true;
}

/** The AI-site origins the browser grants right now (a wider grant such as https://*\/* covers them too). */
export async function grantedAiOrigins(): Promise<string[]> {
  const out: string[] = [];
  for (const o of AIGUARD_ORIGINS) if (await ext.permissions.contains({ origins: [o] }).catch(() => false)) out.push(o);
  return out;
}

let syncing: Promise<boolean> = Promise.resolve(false);
/** Makes the registered watcher match the setting and the grant (idempotent, one at a time). */
export function syncAiGuardScript(): Promise<boolean> {
  const next = syncing.catch(() => false).then(syncOnce);
  syncing = next;
  return next;
}

async function syncOnce(): Promise<boolean> {
  const scripts = aiguardScripts(await aiguardSetting(), await grantedAiOrigins());
  const have = (await ext.scripting.getRegisteredContentScripts({ ids: [ID] })).map((s) => s.id);
  if (have.length) await ext.scripting.unregisterContentScripts({ ids: have });
  if (scripts.length) await ext.scripting.registerContentScripts(scripts);
  return scripts.length > 0;
}

/**
 * "Turn on": call it straight from the click (permissions.request needs the user gesture,
 * so nothing is awaited before it). The setting is stored only when the browser allowed
 * the sites; a refusal leaves it off.
 */
export function requestAiGuard(): Promise<boolean> {
  return ext.permissions
    .request({ origins: [...AIGUARD_ORIGINS] })
    .catch(() => false)
    .then(async (ok) => {
      await ext.storage.local.set({ [AIGUARD_KEY]: ok });
      return ok;
    });
}

export async function turnOffAiGuard(): Promise<void> {
  await ext.storage.local.set({ [AIGUARD_KEY]: false });
}

/** Most words sent to a page (the longest first; detect() drops ASCII words under 4 letters). */
export const MAX_WORDS = 500;

/** The vault's words for the page script: usernames that are not email addresses (those are found anyway) and full names. */
export function vaultWords(items: Iterable<VaultItem>): string[] {
  const out = new Set<string>();
  for (const it of items) {
    if (it.deleted || !it.body) continue;
    const b = it.body as ItemBody & Record<string, unknown>;
    for (const v of [b.username, b.full_name]) {
      if (typeof v !== "string") continue;
      const w = v.trim();
      if (!w || w.includes("@") || w.length > 100) continue;
      if (/^[\x00-\x7f]+$/.test(w) ? w.length < 4 : w.length < 2) continue;
      out.add(w);
    }
  }
  return [...out].sort((a, b) => b.length - a.length).slice(0, MAX_WORDS);
}

// ---------- #2906: the company's rules and the counts ----------
// A company (a Business plan on the CAP SECURITY cloud) sets one action per kind: "redact" (ask,
// placeholders first: the default), "block" (the text as is cannot be pasted; placeholders still
// can) or "notify" (pasted without asking, only counted). The rules come from the browser's
// policy (chrome.storage.managed, set by the company's IT) when there is one, else from the
// vault's server after an unlock. Only counts per site, day and kind go back to the server.

export type AiGuardAction = "redact" | "block" | "notify";
export type AiGuardRules = Partial<Record<string, AiGuardAction>>;
const ACTIONS: readonly AiGuardAction[] = ["redact", "block", "notify"];
const KINDS = ["apikey", "email", "card", "mynumber", "corpnumber", "phone", "vault"] as const;

/** storage.local key: the server's rules as last read (not secret; kept so a locked vault still follows them). */
export const AIGUARD_RULES_KEY = "aiGuardRules";
/** storage.local key: counts waiting to be sent ({ "<day>|<site>": { kind: n } }). */
export const AIGUARD_PENDING_KEY = "aiGuardPending";
/** The key the company's policy uses in chrome.storage.managed (src/managed-schema.json). */
export const MANAGED_KEY = "aiGuardRules";

/** Pure: only kind → action pairs; anything else is dropped. null when there is nothing usable. */
export function parseRules(v: unknown): AiGuardRules | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const out: AiGuardRules = {};
  for (const [k, a] of Object.entries(v)) if ((KINDS as readonly string[]).includes(k) && (ACTIONS as readonly string[]).includes(a as string)) out[k] = a as AiGuardAction;
  return Object.keys(out).length ? out : null;
}

/** Pure: the browser's policy first, then the server's, else none (every kind asks). */
export function effectiveRules(managed: unknown, server: unknown): AiGuardRules {
  return parseRules(managed) ?? parseRules(server) ?? {};
}

export type PasteDecision = { mode: "pass" } | { mode: "ask"; hide: string[]; asIs: boolean };

/**
 * Pure: what the page does with the kinds it found. Kinds set to "notify" are pasted as they are
 * without asking; any other found kind asks, and is hidden by "Paste with placeholders". A kind
 * set to "block" takes "Paste as is" away.
 */
export function decide(found: readonly string[], rules: AiGuardRules): PasteDecision {
  const hide = found.filter((k) => (rules[k] ?? "redact") !== "notify");
  if (!hide.length) return { mode: "pass" };
  return { mode: "ask", hide, asIs: !found.some((k) => rules[k] === "block") };
}

export async function managedRules(): Promise<unknown> {
  try {
    return (await ext.storage.managed?.get([MANAGED_KEY]))?.[MANAGED_KEY] ?? null;
  } catch {
    return null; // no policy schema, or Safari
  }
}

export async function currentRules(): Promise<AiGuardRules> {
  return effectiveRules(await managedRules(), (await ext.storage.local.get([AIGUARD_RULES_KEY]))[AIGUARD_RULES_KEY]);
}

export type Pending = Record<string, Partial<Record<string, number>>>;

/** Pure: adds one paste's counts to the waiting ones (only known kinds, whole numbers, capped). */
export function addPending(p: Pending, day: string, site: string, counts: unknown): Pending {
  const out: Pending = { ...p };
  if (!counts || typeof counts !== "object") return out;
  const key = `${day}|${site}`;
  const cur = { ...(out[key] ?? {}) };
  for (const [k, n] of Object.entries(counts)) {
    if (!(KINDS as readonly string[]).includes(k) || typeof n !== "number" || !Number.isInteger(n) || n <= 0) continue;
    cur[k] = Math.min(10_000, (cur[k] ?? 0) + Math.min(n, 1000));
  }
  if (Object.keys(cur).length) out[key] = cur;
  return out;
}

export const utcDay = (ms = Date.now()) => new Date(ms).toISOString().slice(0, 10);

// ---------- #3103: what the person did (placeholders, as it was, gave up, or the rule stopped it) ----------
// Counted per kind found in the paste, next to the counts above, and sent with them as `outcomes`.
// Numbers only: no text, no found value, no URL.

export const OUTCOMES = ["redacted", "pasted", "cancelled", "blocked"] as const;
export type Outcome = (typeof OUTCOMES)[number];
export type Outcomes = Partial<Record<Outcome, Partial<Record<string, number>>>>;
/** storage.local key: outcomes waiting to be sent ({ "<day>|<site>": { outcome: { kind: n } } }). */
export const AIGUARD_OUTCOME_KEY = "aiGuardOutcomes";

/**
 * Pure: one paste's outcome per kind. `choice` is the button (null when the page did not ask).
 * - not asked (every kind "notify"): all pasted as they were
 * - "Paste with placeholders": the hidden kinds redacted, the "notify" kinds pasted as they were
 * - "Paste as is": all pasted
 * - closed / cancelled: all "blocked" when the company's rule took "Paste as is" away, else "cancelled"
 */
export function outcomesOf(counts: Partial<Record<string, number>>, d: PasteDecision, choice: "masked" | "asis" | "cancel" | null): Outcomes {
  const out: Outcomes = {};
  const put = (o: Outcome, k: string, n: number) => ((out[o] ??= {})[k] = n);
  for (const [k, n] of Object.entries(counts)) {
    if (!(KINDS as readonly string[]).includes(k) || typeof n !== "number" || !Number.isInteger(n) || n <= 0) continue;
    if (d.mode === "pass") put("pasted", k, n);
    else if (choice === "masked") put(d.hide.includes(k) ? "redacted" : "pasted", k, n);
    else if (choice === "asis" && d.asIs) put("pasted", k, n);
    else put(d.asIs ? "cancelled" : "blocked", k, n);
  }
  return out;
}

export type PendingOutcomes = Record<string, Outcomes>;

/** Pure: adds one paste's outcomes to the waiting ones (only known outcomes and kinds, whole numbers, capped like addPending). */
export function addOutcomes(p: PendingOutcomes, day: string, site: string, outcomes: unknown): PendingOutcomes {
  const out: PendingOutcomes = { ...p };
  if (!outcomes || typeof outcomes !== "object") return out;
  const key = `${day}|${site}`;
  const cur: Outcomes = { ...(out[key] ?? {}) };
  for (const [o, kinds] of Object.entries(outcomes)) {
    if (!(OUTCOMES as readonly string[]).includes(o) || !kinds || typeof kinds !== "object") continue;
    const row = { ...(cur[o as Outcome] ?? {}) };
    for (const [k, n] of Object.entries(kinds)) {
      if (!(KINDS as readonly string[]).includes(k) || typeof n !== "number" || !Number.isInteger(n) || n <= 0) continue;
      row[k] = Math.min(10_000, (row[k] ?? 0) + Math.min(n, 1000));
    }
    if (Object.keys(row).length) cur[o as Outcome] = row;
  }
  if (Object.keys(cur).length) out[key] = cur;
  return out;
}

export type CountBody = { site: string; day: string; counts: Partial<Record<string, number>>; outcomes?: Outcomes };

/** Pure: the bodies POST /api/aiguard/counts gets, one per day and site (exactly site, day, counts and, when there are any, outcomes). */
export function countBodies(pending: Pending, outcomes: PendingOutcomes): { key: string; body: CountBody }[] {
  const keys = [...new Set([...Object.keys(pending), ...Object.keys(outcomes)])].sort();
  return keys.map((key) => {
    const [day, site] = key.split("|") as [string, string];
    const o = outcomes[key];
    return { key, body: { site, day, counts: { ...(pending[key] ?? {}) }, ...(o && Object.keys(o).length ? { outcomes: o } : {}) } };
  });
}
