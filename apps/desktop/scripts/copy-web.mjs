// Copies the built web vault (apps/web/dist) into the app. Run `npm run build -w @cap/web` first.
// The app checks these files against build.json every time it starts (src/serve.mjs).
// The server the app talks to is given here, once, as CAP_VAULT_ORIGIN (e.g. https://vault.example.com),
// and written into the app as web/origin.txt. The source code names no server.
import { cpSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadBundle } from "../src/serve.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const from = join(root, "..", "web", "dist");
const to = join(root, "web");
if (!existsSync(join(from, "build.json"))) throw new Error("build the web vault first: npm run build -w @cap/web");
rmSync(to, { recursive: true, force: true });
cpSync(from, to, { recursive: true });
// --test: the e2e test gives the server per run (CAP_VAULT_ORIGIN when it starts the app)
const raw = process.argv.includes("--test") ? "http://localhost" : process.env.CAP_VAULT_ORIGIN || "";
let origin;
try {
  origin = new URL(raw).origin;
} catch {
  throw new Error("set CAP_VAULT_ORIGIN to your server, e.g. CAP_VAULT_ORIGIN=https://vault.example.com");
}
if (!/^https:\/\//.test(origin) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) throw new Error(`CAP_VAULT_ORIGIN must be https (or http on localhost): ${origin}`);
writeFileSync(join(to, "origin.txt"), origin + "\n");
const b = loadBundle(to);
console.log(`web vault copied into the app: ${b.files.size} files, build ${b.build}, server ${origin}`);
