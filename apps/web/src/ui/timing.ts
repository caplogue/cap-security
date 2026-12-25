// ---------- #3355 (点検書 P12・設計 D8): how long each unlock took, kept on this device only ----------
//
// The core's onStage (packages/core/src/client.ts) tells the time of each step. Here the steps of one sign-in or
// unlock become one record: the last 20 are kept in this browser (localStorage) and shown in Support → Diagnostics,
// and the Windows app writes the same line into its passkey.log (capDesktop.timing). Nothing is sent to the server.
// A record holds times, counts and the Worker's placement only: never an email, an id, a URL or an item's name.

import type { StageExtra, StageName } from "@cap/core";
import { client } from "./state.ts";

/** How the vault was opened. */
export type TimingEntry = "signin" | "unlock" | "passkey" | "kept" | "offline";
export type TimingRecord = {
  /** when it finished (ms since 1970) */
  at: number;
  entry: TimingEntry;
  /** ms from the start to the list, without the person's own time in the second step */
  total: number;
  /** [step, ms] in the order they ran (second_wait included, not counted in total) */
  steps: [string, number][];
  /** requests sent */
  rt: number;
  vaults?: number;
  /** items as a power of ten (0, 1, 10, 100 …) */
  items?: number;
  /** Cf-Placement of the last answer, e.g. local-NRT */
  place?: string;
};

export const TIMING_KEY = "cap.timing";
export const TIMING_KEEP = 20;
const ENTRIES: readonly TimingEntry[] = ["signin", "unlock", "passkey", "kept", "offline"];
const STEP = /^[a-z_]{1,12}$/;
const PLACE = /^[a-z]+(-[A-Z]{3})?$/;

const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

type Running = { entry: TimingEntry; t0: number; steps: [string, number][]; rt: number; vaults?: number; items?: number; place?: string; syncEnd: number | null };
let running: Running | null = null;

/** Called by the core for every step; outside a running unlock (a later refresh) it does nothing. */
export function onStage(name: StageName, ms: number, extra?: StageExtra): void {
  const r = running;
  if (!r || !STEP.test(name)) return;
  r.steps.push([name, Math.max(0, Math.round(ms))]);
  if (typeof extra?.rt === "number") r.rt += extra.rt;
  if (typeof extra?.vaults === "number") r.vaults = extra.vaults;
  if (typeof extra?.items === "number") r.items = extra.items;
  if (typeof extra?.place === "string" && PLACE.test(extra.place)) r.place = extra.place;
  if (name === "sync") r.syncEnd = now();
}
client.onStage = onStage;

/** Starts timing one sign-in or unlock (a timing left over from a failed try is dropped). */
export function startTiming(entry: TimingEntry): void {
  running = { entry, t0: now(), steps: [], rt: 0, syncEnd: null };
}

/** Drops the running timing (the try failed): failed tries are not kept. */
export function dropTiming(): void {
  running = null;
}

/** Ends the running timing once the list is ready: keeps it and hands the line to the Windows app. */
export function finishTiming(): TimingRecord | null {
  const r = running;
  running = null;
  if (!r) return null;
  const end = now();
  if (r.syncEnd !== null) r.steps.push(["render", Math.max(0, Math.round(end - r.syncEnd))]);
  const wait = r.steps.filter(([n]) => n === "second_wait").reduce((a, [, ms]) => a + ms, 0);
  const rec: TimingRecord = {
    at: Date.now(),
    entry: r.entry,
    total: Math.max(0, Math.round(end - r.t0 - wait)),
    steps: r.steps,
    rt: r.rt,
    ...(r.vaults !== undefined ? { vaults: r.vaults } : {}),
    ...(r.items !== undefined ? { items: r.items } : {}),
    ...(r.place ? { place: r.place } : {}),
  };
  keep(rec);
  try {
    (globalThis as { capDesktop?: { timing?: (line: string) => void } }).capDesktop?.timing?.(timingLine(rec));
  } catch {
    /* the record is still kept here */
  }
  return rec;
}

/** One line: `unlock <entry> total=… prelogin=… kdf=… … rt=… nvaults=… nitems=… place=…` (the Windows passkey.log, a copy for support). */
export function timingLine(rec: TimingRecord): string {
  const parts = [`unlock ${rec.entry}`, `total=${rec.total}`];
  // a step that ran more than once (a 409 retry) is added up
  const sums = new Map<string, number>();
  for (const [n, ms] of rec.steps) sums.set(n, (sums.get(n) ?? 0) + ms);
  for (const [n, ms] of sums) parts.push(`${n}=${ms}`);
  parts.push(`rt=${rec.rt}`);
  if (rec.vaults !== undefined) parts.push(`nvaults=${rec.vaults}`);
  if (rec.items !== undefined) parts.push(`nitems=${rec.items}`);
  if (rec.place) parts.push(`place=${rec.place}`);
  return parts.join(" ");
}

/** Whether a stored value is a record this version wrote (anything else in the slot is dropped). */
function isRecord(v: unknown): v is TimingRecord {
  const r = v as TimingRecord;
  return (
    !!r &&
    typeof r.at === "number" &&
    ENTRIES.includes(r.entry) &&
    typeof r.total === "number" &&
    typeof r.rt === "number" &&
    Array.isArray(r.steps) &&
    r.steps.every((s) => Array.isArray(s) && typeof s[0] === "string" && STEP.test(s[0]) && typeof s[1] === "number") &&
    (r.place === undefined || (typeof r.place === "string" && PLACE.test(r.place)))
  );
}

/** The kept records, newest first (at most 20). */
export function recentTimings(): TimingRecord[] {
  try {
    const v = JSON.parse(localStorage.getItem(TIMING_KEY) ?? "[]");
    return Array.isArray(v) ? v.filter(isRecord).slice(0, TIMING_KEEP) : [];
  } catch {
    return [];
  }
}

function keep(rec: TimingRecord): void {
  try {
    localStorage.setItem(TIMING_KEY, JSON.stringify([rec, ...recentTimings()].slice(0, TIMING_KEEP)));
  } catch {
    /* storage full or off: nothing kept */
  }
}

/** Forgets the kept records (the diagnostics page's button). */
export function clearTimings(): void {
  try {
    localStorage.removeItem(TIMING_KEY);
  } catch {
    /* nothing */
  }
}

/** Runs the opening step (login, unlock …) with a timing started; a failure drops it. afterUnlock finishes it. */
export async function timedOpen<T>(entry: TimingEntry, fn: () => Promise<T>): Promise<T> {
  startTiming(entry);
  try {
    return await fn();
  } catch (e) {
    dropTiming();
    throw e;
  }
}
