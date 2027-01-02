// #5728 (EU CRA Annex I (2)(c)): automatic security updates for the desktop app people download themselves.
// On by default; the tray menu turns it off ("Install updates automatically") and checks now. When a newer
// version is there the app tells the person and asks: install now (the app restarts) or later (asked again
// after LATER_MS, and installed when the app quits). With automatic updates off, it only tells, with a link.
//
// Where an update comes from, and what is checked BEFORE anything runs:
//   - Windows (the installer from the publisher's download page, src/update-source.mjs): WIN.latest names the version
//     and the SHA-256 of the signed installer (put there only by the operator's publish step, after signtool
//     checked the signature). The download must have that SHA-256 AND a valid Authenticode signature by
//     WIN.publisher (Windows' own check, through PowerShell's Get-AuthenticodeSignature). Then the NSIS
//     installer runs silently (/S) for this user and starts the new version.
//   - Linux (GitHub releases): update-linux.json of the latest release, with its Sigstore bundle signed by the
//     release workflow of this repository (verified as the vault's build.json is, src/sigstore.mjs), names the
//     version and the SHA-256 of the AppImage and the .deb. An AppImage replaces itself; a .deb cannot be
//     installed without root, so it is saved to Downloads and opened in the system's package installer.
//   - The Microsoft Store (MSIX), the Mac and the portable .exe are updated by their own channel or by hand:
//     channel() is null there and nothing is done.
// Any failed check: nothing is installed, the file is deleted, and the next check tries again.
import { createHash } from "node:crypto";
import { chmodSync, existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyBuildSignature } from "./sigstore.mjs";
import { WIN } from "./update-source.mjs";

export { WIN };
export const LINUX_RELEASES = "https://github.com/caplogue/cap-security/releases/latest";
export const linuxManifestUrl = (repository) => `https://github.com/${repository}/releases/latest/download/update-linux.json`;
/** first check after start, then every */
export const FIRST_CHECK_MS = 60 * 1000;
export const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;
/** "Later" asks again after */
export const LATER_MS = 24 * 60 * 60 * 1000;

/** -1, 0, 1 for dotted versions ("0.42.1"); anything after "-" is ignored */
export function compareVersions(a, b) {
  const p = (v) => String(v).split("-")[0].split(".").map((x) => Number.parseInt(x, 10) || 0);
  const [x, y] = [p(a), p(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0) ? 1 : -1;
  return 0;
}

/**
 * Which way this copy of the app is updated: "win" (the installer from the publisher's page), "appimage", "deb", or null
 * (not packaged, the Microsoft Store, a Mac, the portable .exe, or an installer whose publisher names no update
 * list: updated elsewhere).
 */
export function channel({ platform, packaged, windowsStore, env, win = WIN }) {
  if (!packaged) return null;
  if (platform === "win32") return windowsStore || env.PORTABLE_EXECUTABLE_FILE || !win.latest || !win.publisher ? null : "win";
  if (platform === "linux") return env.APPIMAGE ? "appimage" : "deb";
  return null;
}

// ---------- the person's choices (userData/updates.json) ----------

export function loadSettings(dir) {
  try {
    const s = JSON.parse(readFileSync(join(dir, "updates.json"), "utf8"));
    return { auto: s.auto !== false, laterUntil: Number(s.laterUntil) || 0 };
  } catch {
    return { auto: true, laterUntil: 0 };
  }
}
export function saveSettings(dir, s) {
  writeFileSync(join(dir, "updates.json"), JSON.stringify({ auto: s.auto !== false, laterUntil: Number(s.laterUntil) || 0 }));
}

// ---------- what is newer, and checked ----------

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const HEX64 = /^[0-9a-f]{64}$/;

/** The newest version for this channel, or null. Throws when the manifest cannot be trusted. */
export async function findUpdate({ ch, current, fetchBytes, release, win = WIN }) {
  if (ch === "win") {
    const j = JSON.parse((await fetchBytes(win.latest)).toString("utf8"));
    if (!win.publisher || j.publisher !== win.publisher || !HEX64.test(j.setup?.sha256 ?? "") || !/^\d+\.\d+\.\d+$/.test(j.version ?? "")) throw new Error("the update list is not one this app trusts");
    if (compareVersions(j.version, current) <= 0) return null;
    return { version: j.version, url: win.setup, sha256: j.setup.sha256, name: j.setup.name ?? `cap-security-setup-${j.version}.exe` };
  }
  if (ch === "appimage" || ch === "deb") {
    // only a build from a signed release knows its repository and Sigstore's trusted root (copy-web.mjs)
    if (!release?.repository || !release.trustedRoot) throw new Error("this build does not come from a signed release: update it by hand");
    const url = linuxManifestUrl(release.repository);
    const raw = await fetchBytes(url);
    const bundle = JSON.parse((await fetchBytes(`${url}.sigstore.json`)).toString("utf8"));
    verifyBuildSignature(raw, bundle, release.trustedRoot, release.repository);
    const j = JSON.parse(raw.toString("utf8"));
    const f = j[ch];
    if (!/^\d+\.\d+\.\d+$/.test(j.version ?? "") || !f || !HEX64.test(f.sha256 ?? "") || !/^https:\/\/github\.com\//.test(f.url ?? "")) throw new Error("the update list is not one this app trusts");
    if (compareVersions(j.version, current) <= 0) return null;
    return { version: j.version, url: f.url, sha256: f.sha256, name: f.name ?? `cap-security-${j.version}.${ch === "deb" ? "deb" : "AppImage"}` };
  }
  return null;
}

/** Downloads the update into `dir` and returns its path, only when its SHA-256 (and on Windows its signature) checks. */
export async function download({ update, dir, fetchBytes, checkSignature }) {
  const buf = await fetchBytes(update.url);
  if (sha256(buf) !== update.sha256) throw new Error("the downloaded file is not the one the signed list names");
  const path = join(dir, update.name.replace(/[^A-Za-z0-9._-]/g, "_"));
  writeFileSync(path, buf);
  if (checkSignature) {
    try {
      await checkSignature(path);
    } catch (e) {
      rmSync(path, { force: true });
      throw e;
    }
  }
  return path;
}

/** Windows' own Authenticode check of `path`: valid, and signed by `publisher`. `run(cmd, args)` → stdout. */
export async function checkAuthenticode(path, run, publisher = WIN.publisher) {
  const ps = `$s = Get-AuthenticodeSignature -LiteralPath '${path.replace(/'/g, "''")}'; "$($s.Status)|$($s.SignerCertificate.GetNameInfo('SimpleName', $false))"`;
  const out = String(await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps])).trim();
  const [status, signer] = out.split("|");
  if (status !== "Valid") throw new Error(`the installer's signature is not valid (${status || "unknown"})`);
  if (!publisher || signer !== publisher) throw new Error(`the installer is signed by ${signer || "someone unknown"}, not ${publisher}`);
}

/**
 * Puts the checked file in place. Windows: the installer runs silently and starts the new app (`spawn` detached),
 * then this app quits. AppImage: the file replaces the running AppImage, then the app restarts. .deb: opened in
 * the system's package installer (root is asked there). Returns what the caller must do: "quit", "relaunch", "opened".
 */
export function install({ ch, path, env, spawn, openPath }) {
  if (ch === "win") {
    spawn(path, ["/S", "--updated", "--force-run"], { detached: true, stdio: "ignore" }).unref();
    return "quit";
  }
  if (ch === "appimage") {
    const target = env.APPIMAGE;
    if (!target || !existsSync(target)) throw new Error("the running AppImage was not found");
    chmodSync(path, 0o755);
    renameSync(path, target);
    return "relaunch";
  }
  if (ch === "deb") {
    openPath(path);
    return "opened";
  }
  throw new Error("no way to install on this system");
}

/**
 * One check. `ask(update)` → "now" | "later"; `tell(update)` shows that one is there (automatic updates off).
 * Returns what happened, for the log and the tests.
 */
export async function checkOnce(o) {
  const { ch, settings, now, saveSettings: save } = o;
  if (!ch) return { done: "no-channel" };
  const update = await findUpdate(o);
  if (!update) return { done: "current" };
  if (!settings.auto) {
    o.tell(update);
    return { done: "told", version: update.version };
  }
  const path = await download({ ...o, update });
  if (settings.laterUntil > now) return { done: "waiting", version: update.version, path };
  const answer = await o.ask(update);
  if (answer !== "now") {
    save({ ...settings, laterUntil: now + LATER_MS });
    return { done: "later", version: update.version, path };
  }
  save({ ...settings, laterUntil: 0 });
  return { done: install({ ...o, path }), version: update.version, path };
}
