// Copies the built web vault (apps/web/dist) into the Android app (app/src/main/assets/web).
// Run `npm run build -w @cap/web` first. The app checks these files against build.json every
// time it starts (Bundle.java). The server is given here, once, as CAP_VAULT_ORIGIN
// (e.g. https://vault.example.com) and written into the app as origin.txt; the source names no server.
// The Turnstile check's own origin (the server's TURNSTILE_ORIGIN, MASVS-PLATFORM-2) is given as
// CAP_TURNSTILE_ORIGIN and written as turnstile.txt: the vault's policy may frame that origin and nothing
// else, and the server's pages never load in the vault's origin inside the app (Bundle.isServerPage).
// World ID on the server (#2473) is given as CAP_WORLDID=1 and written as worldid.txt: the vault's policy
// then lets its page reach World's bridge (Bundle.WORLDID_BRIDGE), and not otherwise.
// The release build also pins the server's CA keys, given as CAP_VAULT_PINS (scripts/vault-pins.mjs).
// --test: the e2e test's server on the computer, reached from the phone through adb reverse.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { TEST_PORT } from "./port.mjs";
import { androidNetworkXml, vaultPins } from "../../../scripts/vault-pins.mjs";
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const from = join(root, "..", "web", "dist");
const to = join(root, "app", "src", "main", "assets", "web");
if (!existsSync(join(from, "build.json"))) throw new Error("build the web vault first: npm run build -w @cap/web");
const raw = process.argv.includes("--test") ? `http://localhost:${TEST_PORT}` : process.env.CAP_VAULT_ORIGIN || "";
let origin;
try {
  origin = new URL(raw).origin;
} catch {
  throw new Error("set CAP_VAULT_ORIGIN to your server, e.g. CAP_VAULT_ORIGIN=https://vault.example.com");
}
if (!/^https:\/\//.test(origin) && !/^http:\/\/localhost(:\d+)?$/.test(origin)) throw new Error(`CAP_VAULT_ORIGIN must be https (or http on localhost): ${origin}`);
const tsRaw = process.argv.includes("--test") ? "" : process.env.CAP_TURNSTILE_ORIGIN || "";
const turnstile = tsRaw ? new URL(tsRaw).origin : "";
if (turnstile && (turnstile !== tsRaw.replace(/\/$/, "") || !turnstile.startsWith("https://") || turnstile === origin)) {
  throw new Error(`CAP_TURNSTILE_ORIGIN must be https://<host> apart from the vault: ${tsRaw}`);
}
const widRaw = process.argv.includes("--test") ? "" : process.env.CAP_WORLDID || "";
if (widRaw && widRaw !== "1" && widRaw !== "none") throw new Error(`CAP_WORLDID must be 1 or none: ${widRaw}`);
const worldId = widRaw === "1";
// MASVS-NETWORK-2: the release build pins the server (CAP_VAULT_PINS, see scripts/vault-pins.mjs).
// app/src/release/res/xml/network.xml overrides src/main's for the release build only; without pins
// (the test server, CAP_VAULT_PINS=none) it is removed and the release build uses src/main's.
const pins = vaultPins(origin);
const pinned = join(root, "app", "src", "release", "res", "xml", "network.xml");
rmSync(pinned, { force: true });
if (pins) {
  mkdirSync(dirname(pinned), { recursive: true });
  writeFileSync(pinned, androidNetworkXml(pins));
}
rmSync(to, { recursive: true, force: true });
cpSync(from, to, { recursive: true });
writeFileSync(join(to, "origin.txt"), origin + "\n");
if (turnstile) writeFileSync(join(to, "turnstile.txt"), turnstile + "\n");
if (worldId) writeFileSync(join(to, "worldid.txt"), "1\n");
// the same check the app makes when it starts
const manifest = JSON.parse(readFileSync(join(to, "build.json"), "utf8"));
for (const [name, hash] of Object.entries(manifest)) {
  const got = createHash("sha256").update(readFileSync(join(to, name))).digest("hex");
  if (got !== hash) throw new Error(`${name} does not match build.json`);
}
console.log(`web vault copied into the Android app: ${Object.keys(manifest).length} files, server ${origin}, ${turnstile ? `check ${turnstile}` : "no Turnstile frame"}, World ID ${worldId ? "on" : "off"}, ${pins ? `${pins.pins.length} pins until ${pins.expires}` : "not pinned"}`);
