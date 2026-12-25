// #3355 (点検書 P12・設計 D8): CAP_TIMING=1 prints, when the command ends, one line on stderr with the time of each
// step the core reported (packages/core/src/client.ts onStage):
//   cap timing <command> total=… start=… prelogin=… kdf=… login=… vaults=… sync=… decrypt=… logout=… rt=… nvaults=… nitems=… place=…
// total is the whole command from the start of the process, without the person's time in the second step.
// Only step names, numbers and the Worker's placement: never the email, a token, an id, a URL or a value.
import type { CapClient, StageExtra, StageName } from "@cap/core";

type Acc = { steps: Map<string, number>; rt: number; vaults?: number; items?: number; place?: string };
const PLACE = /^[a-z]{1,12}(-[A-Z]{3})?$/;
const COMMAND = /^[a-z][a-z-]{0,15}$/;

/** Whether this run asked for the timing line. */
export const timingAsked = (env: NodeJS.ProcessEnv = process.env): boolean => env.CAP_TIMING === "1";

export function newTiming(): { onStage: (name: StageName, ms: number, extra?: StageExtra) => void; line: (command: string, totalMs: number) => string } {
  const acc: Acc = { steps: new Map(), rt: 0 };
  return {
    onStage(name, ms, extra) {
      if (!/^[a-z_]{1,12}$/.test(name)) return;
      acc.steps.set(name, (acc.steps.get(name) ?? 0) + Math.max(0, Math.round(ms)));
      if (typeof extra?.rt === "number") acc.rt += extra.rt;
      if (typeof extra?.vaults === "number") acc.vaults = extra.vaults;
      if (typeof extra?.items === "number") acc.items = extra.items;
      if (typeof extra?.place === "string" && PLACE.test(extra.place)) acc.place = extra.place;
    },
    line(command, totalMs) {
      const cmd = COMMAND.test(command) ? command : "other";
      const wait = acc.steps.get("second_wait") ?? 0;
      const parts = [`cap timing ${cmd}`, `total=${Math.max(0, Math.round(totalMs - wait))}`];
      for (const [n, ms] of acc.steps) parts.push(`${n}=${ms}`);
      parts.push(`rt=${acc.rt}`);
      if (acc.vaults !== undefined) parts.push(`nvaults=${acc.vaults}`);
      if (acc.items !== undefined) parts.push(`nitems=${acc.items}`);
      if (acc.place) parts.push(`place=${acc.place}`);
      return parts.join(" ");
    },
  };
}

let shared: ReturnType<typeof newTiming> | null = null;

/** #3359: a step the command line times itself (start: the process up to its first client; logout). */
export function timingStage(name: "start" | "logout", ms: number): void {
  shared?.onStage(name as StageName, ms);
}

/**
 * With CAP_TIMING=1: the client's steps are counted, and the line is written to stderr once, when the process exits
 * (every client the command makes adds to the same line). Without it nothing changes.
 */
export function watchTiming(c: CapClient, command: string, env: NodeJS.ProcessEnv = process.env, write: (s: string) => void = (s) => void process.stderr.write(s)): void {
  if (!timingAsked(env)) return;
  if (!shared) {
    const t = (shared = newTiming());
    // node's start and the loading of the command line, up to its first client
    t.onStage("start" as StageName, performance.now());
    process.once("exit", () => write(t.line(command, performance.now()) + "\n"));
  }
  c.onStage = shared.onStage;
}
