// Builds cap-passkey-plugin.exe and the sparse identity package (#1672). Windows only.
//   node native/passkey-plugin/scripts/build.mjs            -> native/passkey-plugin/out/{cap-passkey-plugin.exe, cap-passkey.msix}
// Finds MSVC (Build Tools 2022) and the Windows SDK 10.0.28000+ (webauthnplugin.h) and calls cl.exe / link
// directly (no vcvars). The msix is signed when CAP_PASSKEY_PFX (+ CAP_PASSKEY_PFX_PASS) is set; the
// publisher in the manifest comes from CAP_PASSKEY_PUBLISHER (default the dev certificate's subject).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, copyFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(here, "out");
const pkgVersion = JSON.parse(readFileSync(join(here, "../../package.json"), "utf8")).version;

const newest = (dir, test = () => true) =>
  existsSync(dir) ? readdirSync(dir).filter(test).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).pop() : undefined;

const vsRoots = ["C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools", "C:/Program Files/Microsoft Visual Studio/2022/Community",
  "C:/Program Files/Microsoft Visual Studio/2022/Professional", "C:/Program Files/Microsoft Visual Studio/2022/Enterprise"];
const vs = vsRoots.find((r) => existsSync(join(r, "VC/Tools/MSVC")));
if (!vs) throw new Error("MSVC (Visual Studio 2022 Build Tools) not found");
const msvc = join(vs, "VC/Tools/MSVC", newest(join(vs, "VC/Tools/MSVC")));
const kits = "C:/Program Files (x86)/Windows Kits/10";
const sdk = newest(join(kits, "Include"), (v) => existsSync(join(kits, "Include", v, "um/webauthnplugin.h")));
if (!sdk) throw new Error("Windows SDK with webauthnplugin.h (10.0.28000 or newer) not found");
const inc = (p) => join(kits, "Include", sdk, p);
const lib = (p) => join(kits, "Lib", sdk, p, "x64");
const bin = join(kits, "bin", sdk, "x64");

const env = {
  ...process.env,
  INCLUDE: [join(msvc, "include"), inc("ucrt"), inc("um"), inc("shared"), inc("winrt"), inc("cppwinrt")].join(";"),
  LIB: [join(msvc, "lib/x64"), lib("ucrt"), lib("um")].join(";"),
  PATH: [join(msvc, "bin/Hostx64/x64"), bin, process.env.PATH].join(";"),
};

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const run = (exe, args, cwd = out) => execFileSync(exe, args, { cwd, env, stdio: "inherit" });

// 1. the exe (the application manifest carries the package identity of the sparse package)
const publisher = process.env.CAP_PASSKEY_PUBLISHER || "CN=CAP SECURITY Dev";
const identity = { name: "CAPLOGUE.CAPSECURITY.Passkey", publisher, version: `${pkgVersion}.0` };
const xmlEsc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
const fill = (t) => t.replaceAll("{{NAME}}", identity.name).replaceAll("{{PUBLISHER}}", xmlEsc(identity.publisher)).replaceAll("{{VERSION}}", identity.version);
writeFileSync(join(out, "cap-passkey-plugin.exe.manifest"), fill(readFileSync(join(here, "app.manifest"), "utf8")));
// webauthn.lib in SDK 10.0.28000 has no plugin exports (webauthn.dll does): make an import library for them
const pluginFns = ["WebAuthNPluginGetAuthenticatorState", "WebAuthNPluginAddAuthenticator", "WebAuthNPluginFreeAddAuthenticatorResponse",
  "WebAuthNPluginRemoveAuthenticator", "WebAuthNEncodeMakeCredentialResponse", "WebAuthNDecodeMakeCredentialRequest",
  "WebAuthNFreeDecodedMakeCredentialRequest", "WebAuthNDecodeGetAssertionRequest", "WebAuthNFreeDecodedGetAssertionRequest",
  "WebAuthNEncodeGetAssertionResponse", "WebAuthNPluginAuthenticatorAddCredentials", "WebAuthNPluginAuthenticatorRemoveAllCredentials"];
writeFileSync(join(out, "webauthnplugin.def"), `LIBRARY webauthn.dll\nEXPORTS\n${pluginFns.map((f) => `  ${f}`).join("\n")}\n`);
run(join(msvc, "bin/Hostx64/x64/lib.exe"), ["/nologo", "/def:webauthnplugin.def", "/machine:x64", "/out:webauthnplugin.lib"]);
run(join(msvc, "bin/Hostx64/x64/cl.exe"), ["/nologo", "/std:c++20", "/EHsc", "/O2", "/W3", "/MT", "/DUNICODE", "/D_UNICODE",
  join(here, "plugin.cpp"), "/Fe:cap-passkey-plugin.exe", "/link", "webauthnplugin.lib",
  // #2447: a window-less exe: Windows starts it as the COM server each time its passkey window opens, and a
  // console exe got an empty terminal window then. wmain stays the entry; the commands find their console
  // (or the parent's pipes) themselves, see attachOutput in plugin.cpp
  "/SUBSYSTEM:WINDOWS", "/ENTRY:wmainCRTStartup", "/MANIFEST:EMBED",
  "/MANIFESTINPUT:cap-passkey-plugin.exe.manifest"]);

// 2. the sparse package: only the manifest and logos; the exe stays in the app's install folder
const pk = join(out, "pkg");
mkdirSync(join(pk, "Assets"), { recursive: true });
writeFileSync(join(pk, "AppxManifest.xml"), fill(readFileSync(join(here, "AppxManifest.xml"), "utf8")));
const icon = join(here, "../../web/icon-512.png");
for (const f of ["StoreLogo.png", "Square150x150Logo.png", "Square44x44Logo.png"]) copyFileSync(icon, join(pk, "Assets", f));
run(join(bin, "makeappx.exe"), ["pack", "/o", "/nv", "/d", pk, "/p", join(out, "cap-passkey.msix")]);
if (process.env.CAP_PASSKEY_PFX) {
  run(join(bin, "signtool.exe"), ["sign", "/fd", "SHA256", "/f", process.env.CAP_PASSKEY_PFX,
    ...(process.env.CAP_PASSKEY_PFX_PASS ? ["/p", process.env.CAP_PASSKEY_PFX_PASS] : []), join(out, "cap-passkey.msix")]);
}
rmSync(pk, { recursive: true, force: true });
for (const f of readdirSync(out)) if (!/\.(exe|msix)$/.test(f)) rmSync(join(out, f));
console.log("built", out, "sdk", sdk, "publisher", publisher, process.env.CAP_PASSKEY_PFX ? "(signed)" : "(unsigned)");
