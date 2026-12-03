// v0.21: developer secrets from the vault.
//   cap env …     keep environment variables in an item of kind "env"
//   cap run …     start a program with them (nothing written to disk)
//   cap inject …  fill {{ cap://… }} in a template
//   cap read …    print one value
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { stdin, stdout, stderr } from "node:process";
import { CAP_REF, editEnvText, findRefItem, injectCapRefs, type ItemBody, newId, parseAssignment, parseEnvText, resolveCapRef, type VaultItem } from "@cap/core";
import type { CapClient } from "@cap/core";

export interface EnvDeps {
  unlocked(): Promise<{ client: CapClient }>;
  liveItems(client: CapClient): Promise<VaultItem<ItemBody>[]>;
  usage: string;
}

type Flags = Record<string, string | true>;

/** Variables our own process uses: never handed to the program. */
const OWN_VARS = ["CAP_PASSWORD", "CAP_EXPORT_PASSWORD"];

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
  return file === "-" ? readFileSync(stdin.fd, "utf8") : readFileSync(file, "utf8");
}

export async function envCommand(pos: string[], flags: Flags, deps: EnvDeps) {
  const sub = pos[0];
  if (sub === "set" || sub === "unset" || sub === "import") {
    const title = pos[1];
    const args = pos.slice(2);
    if (!title || !args.length) throw new Error(deps.usage);
    const set = sub === "set" ? args.map(parseAssignment) : sub === "import" ? parseEnvText(readText(args[0]!)) : [];
    const unset = sub === "unset" ? args : [];
    const { items, personal, client } = await snapshot(deps);
    try {
      let hit: VaultItem<ItemBody> | undefined;
      try {
        hit = findRefItem(items, title, personal);
      } catch (e) {
        if (!/^no item/.test((e as Error).message)) throw e;
      }
      if (hit && hit.body!.kind !== "env") throw new Error(`"${hit.body!.title}" is not an environment variables item`);
      if (!hit && sub === "unset") throw new Error(`no item "${title}"`);
      const text = editEnvText(hit ? String(hit.body!.env_vars ?? "") : "", set, unset);
      const n = parseEnvText(text).length;
      if (hit) await client.putItem(hit.id, hit.revision, { ...hit.body!, env_vars: text }, hit.vault_id);
      else await client.putItem(newId(), 0, { title, kind: "env", env_vars: text });
      stdout.write(`${hit ? "Updated" : "Added"} ${title}: ${n} variable${n === 1 ? "" : "s"}${sub === "set" ? " (values typed on a command line can stay in the shell history; cap env import <title> - reads them from standard input)" : ""}\n`);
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
  for (const [k, v] of Object.entries(base)) if (v !== undefined && !OWN_VARS.includes(k)) env[k] = v;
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
  return new Promise((resolve, reject) => {
    const start = (shell: boolean) => {
      const child = spawn(cmd, args, { stdio: "inherit", env, shell, windowsHide: true });
      child.on("error", (e: NodeJS.ErrnoException) => {
        // npm, yarn and other .cmd scripts on Windows start only through the shell
        if (!shell && e.code === "ENOENT" && process.platform === "win32") start(true);
        else reject(e);
      });
      child.on("exit", (code, signal) => resolve(code ?? (signal ? 128 : 1)));
    };
    start(false);
  });
}

export async function injectCommand(pos: string[], flags: Flags, deps: EnvDeps) {
  const file = pos[0];
  if (!file) throw new Error(deps.usage);
  const template = readText(file);
  const { items, personal, client } = await snapshot(deps);
  client.lock();
  const out = await injectCapRefs(template, (ref) => resolveCapRef(items, ref, personal));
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
