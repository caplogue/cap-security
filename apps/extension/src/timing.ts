// #3355 (点検書 P12・設計 D8): how long each unlock of the extension took, step by step, kept in this browser only
// (storage.local "cap.timing", the last 20 lines) and shown on the settings page. Never sent anywhere.
// The line is the web vault's and the Windows app's (apps/web/src/ui/timing.ts):
//   unlock <signin|unlock> total=… prelogin=… kdf=… login=… vaults=… sync=… decrypt=… rt=… nvaults=… nitems=… place=…
// Step names, numbers and the Worker's placement only: never an email, an id, a URL or an item's name.
import type { StageExtra, StageName } from "@cap/core";

export const TIMING_KEY = "cap.timing";
export const TIMING_KEEP = 20;
export const TIMING_LINE = /^unlock (?:signin|unlock)(?: [a-z_]{1,12}=\d{1,9}){1,24}(?: place=[a-z]{1,12}(?:-[A-Z]{3})?)?$/;
const PLACE = /^[a-z]{1,12}(-[A-Z]{3})?$/;

type Store = { get(keys: string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> };

/** Timing of one unlock: give onStage to the client, call line() once the vault is open. */
export function unlockTiming(entry: "signin" | "unlock", now: () => number = () => performance.now()) {
  const t0 = now();
  const steps = new Map<string, number>();
  let rt = 0;
  let vaults: number | undefined;
  let items: number | undefined;
  let place: string | undefined;
  return {
    onStage(name: StageName, ms: number, extra?: StageExtra): void {
      if (!/^[a-z_]{1,12}$/.test(name)) return;
      steps.set(name, (steps.get(name) ?? 0) + Math.max(0, Math.round(ms)));
      if (typeof extra?.rt === "number") rt += extra.rt;
      if (typeof extra?.vaults === "number") vaults = extra.vaults;
      if (typeof extra?.items === "number") items = extra.items;
      if (typeof extra?.place === "string" && PLACE.test(extra.place)) place = extra.place;
    },
    line(): string {
      const total = Math.max(0, Math.round(now() - t0 - (steps.get("second_wait") ?? 0)));
      const parts = [`unlock ${entry}`, `total=${total}`, ...[...steps].map(([n, ms]) => `${n}=${ms}`), `rt=${rt}`];
      if (vaults !== undefined) parts.push(`nvaults=${vaults}`);
      if (items !== undefined) parts.push(`nitems=${items}`);
      if (place) parts.push(`place=${place}`);
      return parts.join(" ");
    },
  };
}

/** The kept lines, newest first. */
export async function recentTimings(store: Store): Promise<string[]> {
  const got: Record<string, unknown> = await store.get([TIMING_KEY]).catch(() => ({}));
  const v = got[TIMING_KEY];
  return Array.isArray(v) ? v.filter((l): l is string => typeof l === "string" && TIMING_LINE.test(l)).slice(0, TIMING_KEEP) : [];
}

/** Keeps one line (with when it was), dropping the oldest past 20. A line of another form is not kept. */
export async function keepTiming(store: Store, line: string): Promise<void> {
  if (!TIMING_LINE.test(line)) return;
  await store.set({ [TIMING_KEY]: [line, ...(await recentTimings(store))].slice(0, TIMING_KEEP) }).catch(() => {});
}
