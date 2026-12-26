// v0.21: developer secrets from the vault.
//   cap env …     keep environment variables in an item of kind "env"
//   cap run …     start a program with them (nothing written to disk)
//   cap inject …  fill {{ cap://… }} in a template
//   cap read …    print one value
import { spawn } from "node:child_process";
import { existsSync, readFileSync, readSync, statSync, writeFileSync } from "node:fs";
import { win32 } from "node:path";
import { stdin, stdout, stderr } from "node:process";
import { CAP_REF, editEnvText, findRefItem, injectCapRefs, type ItemBody, newId, parseEnvText, resolveCapRef, type VaultItem } from "@cap/core";
import type { CapClient } from "@cap/core";
import type { SecretIo } from "./secretarg.ts";

export interface EnvDeps {
  unlocked(): Promise<{ client: CapClient }>;
  liveItems(client: CapClient): Promise<VaultItem<ItemBody>[]>;
  usage: string;
  /** typing a secret without echo (cap env set NAME) */
  io?: SecretIo;
}

type Flags = Record<string, string | true>;

/**
 * Variables our own process uses (CAP_PASSWORD, CAP_EXPORT_PASSWORD, CAP_DEVICE_KEY, CAP_SSO_CODE…):
 * every name starting CAP_ is ours and never handed to the program (監査 T-33).
 */
const isOwnVar = (name: string) => name.toUpperCase().startsWith("CAP_");

async function snapshot(deps: EnvDeps) {
  const { client } = await deps.unlocked();
  try {
    const items = await deps.liveItems(client);
    return { items, personal: client.personalVaultId, client };
  } catch (e) {
    client.lock();
    throw e;
  }
}

/** A value that is itself a reference is followed once (an env item may point at a login's password). */
async function valueOf(items: VaultItem<ItemBody>[], personal: string | null, v: string): Promise<string> {
  return CAP_REF.test(v.trim()) ? resolveCapRef(items, v.trim(), personal) : v;
}

function readText(file: string): string {
  return file === "-" ? readStdin() : readFileSync(file, "utf8");
}

/** All of standard input. A pipe the writer has not filled yet can answer EAGAIN: wait a little and read again (#2409). */
function readStdin(): string {
  const chunks: Buffer[] = [];
  const buf = Buffer.alloc(65536);
  const nap = new Int32Array(new SharedArrayBuffer(4));
  for (let tries = 0; ; ) {
    let n: number;
    try {
      n = readSync(stdin.fd, buf, 0, buf.length, null);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EAGAIN" && tries++ < 6000) {
        Atomics.wait(nap, 0, 0, 10);
        continue;
      }
      if ((e as NodeJS.ErrnoException).code === "EOF") break;
      throw e;
    }
    if (n === 0) break;
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function envCommand(pos: string[], flags: Flags, deps: EnvDeps) {
  const sub = pos[0];
  // cap env --names [query]: "<title>\t<NAME>" for every variable of every env item (never a value).
  // One unlock for the whole list, so a script can learn what to `cap read` / `cap inject` (#2409).
  if (flags.names) {
    const { items, client } = await snapshot(deps);
    client.lock();
    stdout.write(envNames(items, sub ?? ""));
    return;
  }
  if (sub === "set" || sub === "unset" || sub === "import") {
    const title = pos[1];
    const args = pos.slice(2);
    if (!title || !args.length) throw new Error(deps.usage);
    // 監査 T-33: values are never typed on the command line; `set NAME` asks each one without echo
    if (sub === "set" && args.some((a) => a.includes("="))) {
      throw new Error("cap env set takes names only (NAME=value stays in the shell history): cap env set <title> NAME… asks each value, cap env import <title> - reads NAME=value lines from standard input");
    }
    if (sub === "set" && args.some((a) => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(a))) throw new Error("a variable name is letters, digits and _ (not starting with a digit)");
    const set: { key: string; value: string }[] = [];
    if (sub === "set") {
      if (!deps.io) throw new Error("no terminal to type the values on: use cap env import <title> -");
      for (const name of args) set.push({ key: name, value: await deps.io.askSecret(`${name}: `) });
    } else if (sub === "import") set.push(...parseEnvText(readText(args[0]!)));
    const unset = sub === "unset" ? args : [];
    const { items, personal, client } = await snapshot(deps);
    try {
      // --vault ID: look the title up in that vault only. Without this, an item with the same title in another
      // vault was updated instead and the named vault never got its copy
      const vault = typeof flags.vault === "string" ? flags.vault : undefined;
      if (flags.vault !== undefined && !client.vaults().some((v) => v.id === vault)) throw new Error("unknown vault: see cap vaults");
      const scope = vault ? items.filter((i) => i.vault_id === vault) : items;
      let hit: VaultItem<ItemBody> | undefined;
      try {
        hit = findRefItem(scope, title, personal);
      } catch (e) {
        if (!/^no item/.test((e as Error).message)) throw e;
      }
      if (hit && hit.body!.kind !== "env") throw new Error(`"${hit.body!.title}" is not an environment variables item`);
      if (!hit && sub === "unset") throw new Error(`no item "${title}"`);
      const text = editEnvText(hit ? String(hit.body!.env_vars ?? "") : "", set, unset);
      const n = parseEnvText(text).length;
      if (hit) await client.putItem(hit.id, hit.revision, { ...hit.body!, env_vars: text }, hit.vault_id);
      else {
        // --vault ID puts a new item into that vault (cap vaults lists them)
        await client.putItem(newId(), 0, { title, kind: "env", env_vars: text }, vault);
      }
      stdout.write(`${hit ? "Updated" : "Added"} ${title}: ${n} variable${n === 1 ? "" : "s"}\n`);
    } finally {
      client.lock();
    }
    return;
  }
  // cap env <title> [--show]
  const title = sub;
  if (!title) throw new Error(deps.usage);
  const { items, personal, client } = await snapshot(deps);
  client.lock();
  const hit = findRefItem(items, title, personal);
  if (hit.body!.kind !== "env") throw new Error(`"${hit.body!.title}" is not an environment variables item`);
  const vars = parseEnvText(String(hit.body!.env_vars ?? ""));
  if (flags.show) stdout.write(String(hit.body!.env_vars ?? "").replace(/\n?$/, "\n"));
  else for (const v of vars) stdout.write(`${v.key}=********\n`);
  if (!flags.show) stderr.write(`${vars.length} variable${vars.length === 1 ? "" : "s"} (--show prints the values)\n`);
}

/**
 * The environment for `cap run`: ours, then every variable of the --env items,
 * then every value written as cap://… replaced by what it points at.
 */
export async function runEnvironment(base: NodeJS.ProcessEnv, envTitles: string[], items: VaultItem<ItemBody>[], personal: string | null): Promise<{ env: Record<string, string>; names: string[] }> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(base)) if (v !== undefined && !isOwnVar(k)) env[k] = v;
  const names: string[] = [];
  for (const t of envTitles) {
    const it = findRefItem(items, t, personal);
    if (it.body!.kind !== "env") throw new Error(`"${it.body!.title}" is not an environment variables item`);
    for (const v of parseEnvText(String(it.body!.env_vars ?? ""))) {
      env[v.key] = await valueOf(items, personal, v.value);
      names.push(v.key);
    }
  }
  for (const [k, v] of Object.entries(env)) {
    if (CAP_REF.test(v.trim()) && !names.includes(k)) {
      env[k] = await resolveCapRef(items, v.trim(), personal);
      names.push(k);
    }
  }
  return { env, names };
}

export async function runCommand(argv: string[], deps: EnvDeps): Promise<number> {
  const cut = argv.indexOf("--");
  if (cut < 0 || cut === argv.length - 1) throw new Error("usage: cap run [--env TITLE[,TITLE…]] -- <command> [args…]");
  const own = argv.slice(0, cut);
  const [cmd, ...args] = argv.slice(cut + 1) as [string, ...string[]];
  const titles: string[] = [];
  for (let i = 0; i < own.length; i++) {
    if (own[i] === "--env" && own[i + 1]) titles.push(...own[++i]!.split(",").map((s) => s.trim()).filter(Boolean));
    else throw new Error(`unknown option "${own[i]}" (cap run [--env TITLE[,TITLE…]] -- <command>)`);
  }
  const { items, personal, client } = await snapshot(deps);
  client.lock();
  const { env, names } = await runEnvironment(process.env, titles, items, personal);
  if (!names.length) stderr.write("cap run: no variables from the vault (use --env TITLE, or set a variable to cap://<item>/<field>)\n");
  const { file, args: argv2, verbatim } = windowsLaunch(cmd, args, env);
  return new Promise((resolve, reject) => {
    // no shell at all (監査 T-33): a .cmd / .bat goes through cmd.exe with each argument quoted (windowsLaunch)
    const child = spawn(file, argv2, { stdio: "inherit", env, windowsHide: true, windowsVerbatimArguments: verbatim });
    child.on("error", reject);
    child.on("exit", (code, signal) => resolve(code ?? (signal ? 128 : 1)));
  });
}

/** Characters cmd.exe reads even inside quotes (or that end the quoting): a .cmd started with them is refused. */
const CMD_SPECIAL = /[&|<>^%"\r\n]/;

export interface LaunchHost {
  platform: NodeJS.Platform;
  isFile(path: string): boolean;
}

const realHost: LaunchHost = {
  platform: process.platform,
  isFile: (p) => {
    try {
      return existsSync(p) && statSync(p).isFile();
    } catch {
      return false;
    }
  },
};

/** Where Windows would find `cmd` (PATH × PATHEXT, as cmd.exe does), or null. */
function findOnWindows(cmd: string, env: Record<string, string>, host: LaunchHost): string | null {
  const get = (name: string) => Object.entries(env).find(([k]) => k.toUpperCase() === name)?.[1] ?? "";
  const exts = (get("PATHEXT") || ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean);
  const withExt = (base: string) => (win32.extname(base) ? [base, ...exts.map((e) => base + e)] : exts.map((e) => base + e));
  const hasDir = /[\\/]/.test(cmd) || win32.isAbsolute(cmd);
  const dirs = hasDir ? [""] : [".", ...get("PATH").split(";").filter(Boolean)];
  for (const d of dirs) for (const f of withExt(d ? win32.join(d, cmd) : cmd)) if (host.isFile(f)) return f;
  return null;
}

/**
 * How to start `cmd` without a shell. Elsewhere than Windows, and for a Windows program (.exe), as is.
 * A Windows .cmd / .bat (npm, yarn…) runs only in cmd.exe: `cmd.exe /d /s /c "<"file" "arg"…>"`, every part
 * quoted, and refused when an argument holds a character cmd.exe would still read (& | < > ^ % ").
 */
export function windowsLaunch(cmd: string, args: string[], env: Record<string, string>, host: LaunchHost = realHost): { file: string; args: string[]; verbatim: boolean } {
  if (host.platform !== "win32") return { file: cmd, args, verbatim: false };
  const found = findOnWindows(cmd, env, host);
  if (!found || !/\.(cmd|bat)$/i.test(found)) return { file: cmd, args, verbatim: false };
  for (const a of [found, ...args]) {
    if (CMD_SPECIAL.test(a)) throw new Error(`cap run: ${found} is a batch file and an argument holds a character cmd.exe would read (& | < > ^ % "); start it from a terminal instead`);
  }
  const comspec = Object.entries(env).find(([k]) => k.toUpperCase() === "COMSPEC")?.[1] || "cmd.exe";
  const line = [found, ...args].map((a) => `"${a}"`).join(" ");
  return { file: comspec, args: ["/d", "/s", "/c", `"${line}"`], verbatim: true };
}

/** "<title>\t<NAME>\n" for every variable of every env item whose title contains q (never a value). */
export function envNames(items: VaultItem<ItemBody>[], q = ""): string {
  const want = q.toLowerCase();
  let out = "";
  for (const it of items) {
    const b = it.body;
    if (!b || it.deleted || b.kind !== "env" || (want && !String(b.title).toLowerCase().includes(want))) continue;
    let vars: { key: string }[] = [];
    try {
      vars = parseEnvText(String(b.env_vars ?? ""));
    } catch {
      continue;
    }
    for (const v of vars) out += `${b.title}\t${v.key}\n`;
  }
  return out;
}

/** {{ cap-all://<title prefix>/<NAME> }}: every env item whose title starts with the prefix and has NAME (#3878). */
export const CAP_ALL_TEMPLATE = /\{\{\s*cap-all:\/\/([^\s{}/]*)\/([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g;

/** Fill the template in one pass: each {{ cap-all://prefix/NAME }} becomes a JSON object {title: value} ({} when none
 *  match), each {{ cap://… }} its value. A value is never read again as a template (a secret may hold "{{"). */
export async function fillTemplate(template: string, items: VaultItem<ItemBody>[], personal: string | null): Promise<string> {
  let out = "";
  let at = 0;
  for (const m of template.matchAll(CAP_ALL_TEMPLATE)) {
    out += await injectCapRefs(template.slice(at, m.index), (ref) => resolveCapRef(items, ref, personal));
    out += await capAll(decodeURIComponent(m[1]!), m[2]!, items, personal);
    at = m.index! + m[0].length;
  }
  return out + (await injectCapRefs(template.slice(at), (ref) => resolveCapRef(items, ref, personal)));
}

async function capAll(prefix: string, name: string, items: VaultItem<ItemBody>[], personal: string | null): Promise<string> {
  {
    const obj: Record<string, string> = {};
    for (const it of items) {
      const b = it.body;
      if (!b || it.deleted || b.kind !== "env" || !String(b.title).startsWith(prefix)) continue;
      let v;
      try {
        v = parseEnvText(String(b.env_vars ?? "")).find((x) => x.key === name);
      } catch {
        continue;
      }
      if (v) obj[String(b.title)] = await valueOf(items, personal, v.value);
    }
    return JSON.stringify(obj);
  }
}

/** The line between the names (--names) and the filled template: no title or variable name holds a NUL. */
export const NAMES_END = "\0\n";

export async function injectCommand(pos: string[], flags: Flags, deps: EnvDeps) {
  const file = pos[0];
  if (!file) throw new Error(deps.usage);
  const template = readText(file);
  const { items, personal, client } = await snapshot(deps);
  client.lock();
  // --names: the names list first (as cap env --names), so a script learns names and values in ONE unlock
  // (one service_login in the audit log instead of two, #3878)
  const head = flags.names ? envNames(items) + NAMES_END : "";
  const out = head + (await fillTemplate(template, items, personal));
  if (typeof flags.out === "string") {
    writeFileSync(flags.out, out, { mode: 0o600, flag: flags.force ? "w" : "wx" });
    stderr.write(`Wrote ${flags.out} (it holds secrets in clear: keep it out of git and delete it when done)\n`);
  } else stdout.write(out);
}

export async function readCommand(pos: string[], deps: EnvDeps) {
  const ref = pos[0];
  if (!ref) throw new Error(deps.usage);
  const { items, personal, client } = await snapshot(deps);
  client.lock();
  stdout.write((await resolveCapRef(items, ref, personal)) + (stdout.isTTY ? "\n" : ""));
}
