// Copies the built web vault (apps/web/dist) into the app. Run `npm run build -w @cap/web` first.
// The app checks these files against build.json every time it starts (src/serve.mjs).
// The server the app talks to is given here, once, as CAP_VAULT_ORIGIN (e.g. https://vault.example.com),
// and written into the app as web/origin.txt. The source code names no server.
import { copyFileSync, cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadBundle, turnstileOriginOf } from "../src/serve.mjs";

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
// The server's Turnstile check runs on its own origin (TURNSTILE_ORIGIN on the server); the app's CSP
// must let that one origin into frame-src or sign-up never passes the check (#2482). Given as
// CAP_TURNSTILE_ORIGIN (or "none"), otherwise read from the server's /api/health. --test: none.
// World ID on the server (#2473): the vault's page talks to World's bridge, which the app's CSP lets
// through only then. Given as CAP_WORLDID ("1" or "none"), otherwise read from /api/health. --test: none.
let turnstile = "";
let worldId = false;
const tRaw = process.env.CAP_TURNSTILE_ORIGIN;
const wRaw = process.env.CAP_WORLDID;
if (wRaw && wRaw !== "1" && wRaw !== "none") throw new Error(`CAP_WORLDID must be 1 or none: ${wRaw}`);
const test = process.argv.includes("--test");
let health;
const readHealth = async (what, name) => {
  if (health) return health;
  try {
    return (health = await (await fetch(`${origin}/api/health`, { signal: AbortSignal.timeout(15000) })).json());
  } catch (e) {
    throw new Error(`could not read ${origin}/api/health for ${what} (${e?.message ?? e}): set ${name} (or "none")`);
  }
};
if (test || tRaw === "none") turnstile = "";
else if (tRaw) {
  turnstile = turnstileOriginOf(tRaw);
  if (!turnstile) throw new Error(`CAP_TURNSTILE_ORIGIN must be one https origin (or "none"): ${tRaw}`);
} else {
  const h = await readHealth("the Turnstile origin", "CAP_TURNSTILE_ORIGIN");
  turnstile = h?.turnstile === true ? turnstileOriginOf(h.turnstile_origin) : "";
}
if (test || wRaw === "none") worldId = false;
else if (wRaw === "1") worldId = true;
else worldId = (await readHealth("World ID", "CAP_WORLDID"))?.worldid === true;
writeFileSync(join(to, "turnstile.txt"), turnstile + "\n");
writeFileSync(join(to, "worldid.txt"), (worldId ? "1" : "") + "\n");
// 監査 T-13: CAP_RELEASE_DIR = the files of a signed release (build.json or build-hosted.json with
// its .sigstore.json) and Sigstore's trusted_root.json; CAP_RELEASE_REPO = the repository that
// signed it. The web vault built here must be byte for byte the signed one; the app then checks
// the signature every time it starts (src/serve.mjs → checkSignature).
const relDir = process.env.CAP_RELEASE_DIR;
if (relDir) {
  const repository = process.env.CAP_RELEASE_REPO || "caplogue/cap-security";
  const built = readFileSync(join(to, "build.json"));
  const name = ["build.json", "build-hosted.json"].find((n) => existsSync(join(relDir, n)) && readFileSync(join(relDir, n)).equals(built));
  if (!name) throw new Error(`the web vault built here is not the one signed in ${relDir} (build.json / build-hosted.json): build the release's tag`);
  copyFileSync(join(relDir, `${name}.sigstore.json`), join(to, "build.json.sigstore.json"));
  copyFileSync(join(relDir, "trusted_root.json"), join(to, "trusted_root.json"));
  writeFileSync(join(to, "release.json"), JSON.stringify({ repository, file: name }) + "\n");
}
const b = loadBundle(to);
console.log(`web vault copied into the app: ${b.files.size} files, build ${b.build}, server ${origin}, turnstile ${b.turnstileOrigin || "(self)"}, World ID ${b.worldId ? "on" : "off"}${b.signed ? `, signed by ${b.signed.identity}` : ", unsigned (a build of your own)"}`);
