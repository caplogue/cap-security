// Builds the extension for Chrome, Firefox and Safari from one source tree:
//   dist/chrome/   dist/firefox/   dist/safari/   (load unpacked from here)
//   (Safari: on a Mac, scripts/safari-xcode.sh wraps dist/safari/ in an Xcode project)
//   dist/cap-security-chrome-<v>.zip       (store upload)
//   dist/cap-security-firefox-<v>.zip
//   dist/cap-security-safari-<v>.zip
// Deterministic: same source, same bytes (fixed zip timestamps, sorted
// entries). Fails if any bundle contains eval or new Function.
//
// The operator's values are not in the source: the vault a new install points
// at and the "About" link come from the environment, so the store build and the
// signed release (release.yml) are built from the same tree:
//   CAP_DEFAULT_SERVER=https://vault.host   (default: https://vault.example.com)
//   CAP_ABOUT_URL=https://site/             (default: this repository)
// Same source + same values = same zip.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateRawSync } from "node:zlib";
import { build } from "esbuild";
import { buildManifest } from "../src/manifest.ts";
import { STORE_TEXT, messagesOf } from "../src/store-text.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = join(root, "src");
const dist = join(root, "dist");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
// #3395 (4): a release build stops when the extension would carry no signed release lists
if (process.env.CAP_RELEASE === "1") {
  const { assertReleaseLists } = await import("./release-check.mjs");
  assertReleaseLists(JSON.parse(readFileSync(join(src, "release-hashes.json"), "utf8")));
}

/** What the source carries (the open build). */
export const OPEN_BRAND = { server: "https://vault.example.com", about: "https://github.com/caplogue/cap-security" };
const brand = {
  server: process.env.CAP_DEFAULT_SERVER || OPEN_BRAND.server,
  about: process.env.CAP_ABOUT_URL || OPEN_BRAND.about,
};
if (!/^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(brand.server)) throw new Error(`CAP_DEFAULT_SERVER must be https://host (no path): ${brand.server}`);
if (!/^https:\/\/[a-z0-9.-]+(:\d+)?(\/[A-Za-z0-9._~\/-]*)?$/.test(brand.about)) throw new Error(`CAP_ABOUT_URL must be a plain https URL: ${brand.about}`);
const shown = (url) => url.replace(/^https:\/\//, "").replace(/\/$/, "");

/** options.html with the build's values in place of the source's (each spot must be found exactly once). */
function brandOptions(html) {
  const swaps = [
    [`href="${OPEN_BRAND.server}/"`, `href="${brand.server}/"`],
    [`>${shown(OPEN_BRAND.server)}<`, `>${shown(brand.server)}<`],
    [`placeholder="${OPEN_BRAND.server}"`, `placeholder="${brand.server}"`],
    [`href="${OPEN_BRAND.about}"`, `href="${brand.about}"`],
    [`>${shown(OPEN_BRAND.about)}<`, `>${shown(brand.about)}<`],
  ];
  for (const [from, to] of swaps) {
    if (html.split(from).length !== 2) throw new Error(`options.html: expected ${from} exactly once`);
    html = html.replace(from, () => to);
  }
  return html;
}

rmSync(dist, { recursive: true, force: true });

const entries = ["background", "content", "inline", "popup", "options", "offscreen", "passkey", "unlock", "passkey-page", "passkey-bridge", "aiguard-page"];
const bundles = {};
for (const name of entries) {
  const out = await build({
    entryPoints: [join(src, `${name}.ts`)],
    bundle: true,
    // Classic scripts everywhere: content.js is injected with
    // scripting.executeScript({files}), which does not take modules.
    format: "iife",
    target: "es2022",
    minify: true,
    legalComments: "none",
    write: false,
    charset: "utf8",
    define: { __CAP_DEFAULT_SERVER__: JSON.stringify(brand.server) },
  });
  const js = out.outputFiles[0].contents;
  const text = Buffer.from(js).toString("utf8");
  if (/\beval\s*\(|new\s+Function\s*\(/.test(text)) throw new Error(`${name}.js contains eval or new Function`);
  bundles[`${name}.js`] = js;
}

const statics = ["popup.html", "popup.css", "options.html", "offscreen.html", "passkey.html", "unlock.html"];

// Text files are copied with LF line endings so a Windows checkout (CRLF via
// core.autocrlf) builds the same zip bytes as a LF clone. Binary files (icons)
// are copied as-is; esbuild output is already LF.
const readText = (path) => Buffer.from(readFileSync(path, "utf8").replace(/\r\n?/g, "\n"), "utf8");

// ---- minimal deterministic zip writer (deflate, no extra fields) ----
function zip(files) {
  const names = Object.keys(files).sort();
  const local = [];
  const central = [];
  let offset = 0;
  const DOS_TIME = 0; // 00:00:00
  const DOS_DATE = (2026 - 1980) << 9 | 1 << 5 | 1; // 2026-01-01
  for (const name of names) {
    const data = Buffer.from(files[name]);
    const comp = deflateRawSync(data, { level: 9 });
    const crc = crc32(data) >>> 0;
    const nameBuf = Buffer.from(name, "utf8");
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6); // UTF-8 names
    lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(DOS_TIME, 10);
    lh.writeUInt16LE(DOS_DATE, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    local.push(lh, nameBuf, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(DOS_TIME, 12);
    ch.writeUInt16LE(DOS_DATE, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    central.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + comp.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(names.length, 8);
  end.writeUInt16LE(names.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, cd, end]);
}

const summary = {};
for (const target of ["chrome", "firefox", "safari"]) {
  const dir = join(dist, target);
  mkdirSync(dir, { recursive: true });
  const files = { ...bundles };
  if (target !== "chrome") {
    delete files["offscreen.js"];
  }
  if (target === "chrome") files["managed-schema.json"] = readText(join(src, "managed-schema.json"));
  for (const f of statics) {
    if (target !== "chrome" && f === "offscreen.html") continue;
    files[f] = f === "options.html" ? Buffer.from(brandOptions(readText(join(src, f)).toString("utf8")), "utf8") : readText(join(src, f));
  }
  for (const size of [16, 32, 48, 128]) files[`icons/icon-${size}.png`] = readFileSync(join(src, "icons", `icon-${size}.png`));
  for (const lang of Object.keys(STORE_TEXT)) files[`_locales/${lang}/messages.json`] = JSON.stringify(messagesOf(lang), null, 2) + "\n";
  files["manifest.json"] = JSON.stringify(buildManifest(target, version), null, 2) + "\n";
  // GPL-3.0: the license text travels with every build that is handed out.
  files["LICENSE"] = readText(join(root, "LICENSE"));
  for (const [name, data] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true });
    writeFileSync(join(dir, name), data);
  }
  const z = zip(files);
  const zipName = `cap-security-${target}-${version}.zip`;
  writeFileSync(join(dist, zipName), z);
  summary[zipName] = createHash("sha256").update(z).digest("hex");
}
writeFileSync(join(dist, "build.json"), JSON.stringify(summary, null, 2) + "\n");
// The store name must match the registration record on the company dashboard (#5480).
// regcheck exits 1 on a mismatch, so a build with a different name never reaches a store.
{
  const { spawnSync } = await import("node:child_process");
  const regcheck = join(root, "..", "..", "..", "_shared", "market-kit", "regcheck.py");
  if (existsSync(regcheck)) {
    const r = spawnSync(process.platform === "win32" ? "python" : "python3", [regcheck, "file", join(dist, "chrome"), "--svc", "capsec"], { encoding: "utf8" });
    process.stdout.write(r.stdout || "");
    if (r.status !== 0) throw new Error("the extension's name differs from the registration record (/admin/reg)\n" + (r.stderr || ""));
  }
}
console.log(`extension built (vault ${brand.server}, about ${brand.about}):`, summary);
