// #1628 machine keys: one computer (or one cloud job) reads one shared vault without a master password.
//
// A machine key is a service account of kind "machine" (server: one vault, read only, every write 403).
// `cap machine add` makes it on the owner's device; its token goes to the OS credential store, and
// ~/.cap/machine.json keeps only which vault and which machine id (never a secret). With that file, or with
// CAP_MACHINE_TOKEN set (from `cap machine export`, for a cloud job), cap read / run / inject sign in with
// the machine key and ask for no password.
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ID_RE } from "@cap/core/encoding";

export interface MachineFile {
  /** the shared vault it reads */
  vault: string;
  /** the machine key's id (its service account id) */
  machine: string;
  /** what its owner called it */
  name: string;
}

export interface MachineTokens {
  get(id: string): string | null;
}

export const machineFile = (dir: string) => join(dir, "machine.json");

export function readMachine(dir: string): MachineFile | null {
  const f = machineFile(dir);
  if (!existsSync(f)) return null;
  let o: Partial<MachineFile>;
  try {
    o = JSON.parse(readFileSync(f, "utf8")) as Partial<MachineFile>;
  } catch {
    throw new Error(`${f} is not readable JSON: remove it or run cap machine add again`);
  }
  if (typeof o?.vault !== "string" || !ID_RE.test(o.vault) || typeof o.machine !== "string" || !ID_RE.test(o.machine)) {
    throw new Error(`${f} does not name a vault and a machine id: remove it or run cap machine add again`);
  }
  return { vault: o.vault, machine: o.machine, name: typeof o.name === "string" ? o.name : "" };
}

export function writeMachine(dir: string, m: MachineFile): void {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(machineFile(dir), JSON.stringify({ vault: m.vault, machine: m.machine, name: m.name }, null, 2) + "\n", { mode: 0o600 });
}

export function removeMachine(dir: string): void {
  rmSync(machineFile(dir), { force: true });
}

/**
 * The machine token for this command, or null (sign in as the person).
 *   CAP_MACHINE_TOKEN  always (a cloud job has no credential store)
 *   ~/.cap/machine.json  only for the commands that read (cap read, run, inject); its token comes from the store
 */
export function machineToken(o: { dir: string; env: NodeJS.ProcessEnv; reading: boolean; tokens: () => MachineTokens }): string | null {
  const fromEnv = (o.env.CAP_MACHINE_TOKEN ?? "").trim();
  if (fromEnv) return fromEnv;
  if (!o.reading) return null;
  const m = readMachine(o.dir);
  if (!m) return null;
  const t = o.tokens().get(m.machine);
  if (!t) {
    throw new Error(
      `${machineFile(o.dir)} names machine key ${m.machine}, but its token is not in the OS credential store of this computer: ` +
        "run cap machine add again (or remove machine.json to sign in as yourself)",
    );
  }
  return t;
}
