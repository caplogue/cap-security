// Dev setup of the Windows passkey provider on this PC (#1672). Run once from a normal terminal:
//   node cap-security/apps/desktop/native/passkey-plugin/scripts/dev-setup.mjs
// 1. trusts the dev certificate (Windows asks with UAC: the one human step)
// 2. installs the newest desktop build from release/ for this user (silent, no admin)
// 3. starts CAP SECURITY: at start it installs the identity package and registers itself (ospasskey.mjs ensurePlugin)
// Then turn CAP SECURITY on in Settings > Accounts > Passkeys > Advanced options and try webauthn.io in Edge.
// check.mjs tells when it works.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = join(dirname(fileURLToPath(import.meta.url)), "..");
const exe = join(here, "out/cap-passkey-plugin.exe");
const cer = join(process.env.USERPROFILE, ".config/cap-security/cap-passkey-dev.cer");
const release = join(here, "../../release");
const version = (f) => f.match(/Setup ([\d.]+)\.exe$/)?.[1].split(".").map(Number) ?? [];
const newer = (a, b) => { for (let i = 0; i < 3; i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) - (b[i] ?? 0); return 0; };
const setup = readdirSync(release).filter((f) => /^CAP SECURITY Setup [\d.]+\.exe$/.test(f)).sort((a, b) => newer(version(a), version(b))).pop();
if (!existsSync(exe) || !existsSync(cer) || !setup) throw new Error("build first: npm run plugin (signed) and npm run dist");

console.log("1/3 trust the dev certificate (UAC)");
execFileSync(exe, ["trust-cert", cer], { stdio: "inherit" });
console.log("2/3 install", setup);
execFileSync(join(release, setup), ["/S", "/currentuser"], { stdio: "inherit" });
const app = join(process.env.LOCALAPPDATA, "Programs/CAP SECURITY/CAP SECURITY.exe");
if (!existsSync(app)) throw new Error("not installed: " + app);
console.log("3/3 start CAP SECURITY (it registers the passkey provider)");
spawn(app, [], { detached: true, stdio: "ignore" }).unref();
const plugin = join(process.env.LOCALAPPDATA, "Programs/CAP SECURITY/resources/passkey/cap-passkey-plugin.exe");
for (let i = 0; i < 30; i++) {
  await new Promise((r) => setTimeout(r, 2000));
  let out = "";
  try { out = execFileSync(plugin, ["state"], { encoding: "utf8" }); } catch (e) { out = String(e.stdout ?? ""); }
  if (/^(enabled|disabled)/.test(out)) {
    console.log("registered:", out.trim(), "- turn it on: Settings > Accounts > Passkeys > Advanced options > CAP SECURITY");
    process.exit(0);
  }
}
console.log("not registered yet; see %LOCALAPPDATA%\\CAP SECURITY logs");
process.exit(2);
