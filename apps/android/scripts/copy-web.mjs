// Copies the built web vault (apps/web/dist) into the Android app (app/src/main/assets/web).
// Run `npm run build -w @cap/web` first. The app checks these files against build.json every
// time it starts (Bundle.java). The server is given here, once, as CAP_VAULT_ORIGIN
// (e.g. https://vault.example.com) and written into the app as origin.txt; the source names no server.
// --test: the e2e test's server on the computer, reached from the phone through adb reverse.
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { TEST_PORT } from "./port.mjs";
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
rmSync(to, { recursive: true, force: true });
cpSync(from, to, { recursive: true });
writeFileSync(join(to, "origin.txt"), origin + "\n");
// the same check the app makes when it starts
const manifest = JSON.parse(readFileSync(join(to, "build.json"), "utf8"));
for (const [name, hash] of Object.entries(manifest)) {
  const got = createHash("sha256").update(readFileSync(join(to, name))).digest("hex");
  if (got !== hash) throw new Error(`${name} does not match build.json`);
}
console.log(`web vault copied into the Android app: ${Object.keys(manifest).length} files, server ${origin}`);
