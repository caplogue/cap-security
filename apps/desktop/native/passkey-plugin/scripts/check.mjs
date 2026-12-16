// Done-check for #1672 (pm.py --check "cmd ..."): exit 0 only when CAP SECURITY is an enabled passkey provider on
// this PC AND Windows has already created and used a passkey through it (the plugin's own log lines).
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const plugin = join(process.env.LOCALAPPDATA, "Programs/CAP SECURITY/resources/passkey/cap-passkey-plugin.exe");
const logf = join(process.env.LOCALAPPDATA, "CAP SECURITY/passkey-plugin.log");
let state = "";
try { state = existsSync(plugin) ? execFileSync(plugin, ["state"], { encoding: "utf8" }).trim() : "not installed"; } catch (e) { state = String(e.stdout ?? "").trim(); }
// the plugin runs with the package identity, so Windows may redirect its LOCALAPPDATA to the package's LocalCache
const pkgs = join(process.env.LOCALAPPDATA, "Packages");
const logs = [logf];
try {
  for (const d of readdirSync(pkgs)) if (d.startsWith("CAPLOGUE.CAPSECURITY.Passkey_")) logs.push(join(pkgs, d, "LocalCache/Local/CAP SECURITY/passkey-plugin.log"));
} catch {}
const log = logs.filter((f) => existsSync(f)).map((f) => readFileSync(f, "utf8")).join("\n");
const made = / create ok/.test(log), used = / get ok/.test(log);
console.log(`state=${state} create=${made} get=${used}`);
process.exit(state === "enabled" && made && used ? 0 : 1);
