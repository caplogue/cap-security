// `npm run deploy`: wrangler deploy with the git commit as the version's mark.
//
// Every version carries --tag <short sha> and --message git:<sha>, so `wrangler deployments list` and
// `wrangler versions list` tell our versions from anyone else's (a version without the mark was not
// deployed this way). A tree with uncommitted changes under this project is refused: its sha would
// name code that was not what went out. Extra arguments go to wrangler (e.g. --env, --dry-run).
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const server = join(dirname(fileURLToPath(import.meta.url)), "..");
const project = join(server, "..", "..");
const git = (...a) => execFileSync("git", ["-C", project, ...a], { encoding: "utf8" }).trim();

let sha;
try {
  sha = git("rev-parse", "--short=12", "HEAD");
} catch {
  console.error("deploy: not a git checkout; deploy from a clone so the version can carry its commit");
  process.exit(1);
}
const dirty = git("status", "--porcelain", "--", ".");
if (dirty) {
  console.error(`deploy: uncommitted changes, commit them first (the version is marked with ${sha}):\n${dirty}`);
  process.exit(1);
}
const wrangler = join(project, "node_modules", "wrangler", "bin", "wrangler.js");
const extra = process.argv.slice(2);

// The code reads the columns of every migration in migrations/; a version that goes out before its
// migration is applied answers 500 on those routes (0058 on 2026-12-12). Refuse while the remote D1 of
// the same config still has migrations to apply. CAP_DEPLOY_SKIP_MIGRATIONS=1 skips the check.
if (!extra.includes("--dry-run") && process.env.CAP_DEPLOY_SKIP_MIGRATIONS !== "1") {
  const ci = extra.indexOf("--config");
  const config = ci >= 0 ? ["--config", extra[ci + 1]] : [];
  const m = spawnSync(process.execPath, [wrangler, "d1", "migrations", "list", "DB", "--remote", ...config], { cwd: server, encoding: "utf8" });
  const said = `${m.stdout ?? ""}\n${m.stderr ?? ""}`;
  if (/No migrations to apply/.test(said)) console.log("deploy: remote D1 has every migration");
  else {
    const pending = [...said.matchAll(/(\d{4}_[\w-]+\.sql)/g)].map((x) => x[1]);
    console.error(
      m.status === 0 && pending.length
        ? `deploy: the remote D1 still has migrations to apply, apply them first (wrangler d1 migrations apply DB --remote${config.length ? " " + config.join(" ") : ""}):\n  ${[...new Set(pending)].join("\n  ")}`
        : `deploy: could not read the remote D1's migrations (set CAP_DEPLOY_SKIP_MIGRATIONS=1 to deploy without the check):\n${said.trim().slice(-600)}`,
    );
    process.exit(1);
  }
}

const args = [wrangler, "deploy", "--tag", sha, "--message", `git:${sha}`, ...extra];
console.log(`deploy: version marked ${sha}`);
const r = spawnSync(process.execPath, args, { cwd: server, stdio: "inherit" });
if (r.status !== 0) process.exit(r.status ?? 1);

// The operator keeps the web vault's right values (build.json) outside this origin and compares the live
// files with them every hour (10-drill-01 hole 3). After a deploy of the default config the values are put
// there again, or the next check reports the new files as changed. Only where the operator's tool sits next
// to this checkout; a fork without it skips this.
const keeper = join(project, "..", "caplogue-site", "scripts", "vault-web.py");
if (!extra.includes("--dry-run") && !extra.includes("--config") && !extra.includes("--env") && existsSync(keeper)) {
  const py = process.platform === "win32" ? "python" : "python3";
  const p = spawnSync(py, [keeper, "put", join(project, "apps", "web", "dist", "build.json"), `deploy ${sha}`], { stdio: "inherit" });
  if (p.status !== 0) {
    console.error(`deploy: the version is out, but the web vault's right values were not put outside; run: ${py} ${keeper} put`);
    process.exit(1);
  }
}

// #3394 (監査 T-13): the extension compares the vault's index.html and app.js with the signed lists of the
// latest releases, so every deploy of the default config gets its own list. hosted-sign.py checks that the
// instance serves this build byte for byte (apps/web/scripts/hosted-list.mjs) and only then starts the
// release workflow (job "hosted"), which checks the same again before it signs build-hosted.json. Only on
// the operator's checkout (next to the keeper); CAP_DEPLOY_SKIP_SIGN=1 skips it.
const signer = join(project, "..", "caplogue-site", "scripts", "hosted-sign.py");
if (!extra.includes("--dry-run") && !extra.includes("--config") && !extra.includes("--env") && existsSync(signer) && process.env.CAP_DEPLOY_SKIP_SIGN !== "1") {
  const py = process.platform === "win32" ? "python" : "python3";
  const p = spawnSync(py, [signer, join(project, "apps", "web", "dist", "build.json")], { stdio: "inherit" });
  if (p.status !== 0) {
    console.error(`deploy: the version ${sha} is out, but its hash list was not signed (a task was added); run: ${py} ${signer}`);
    process.exit(1);
  }
}

// #3368 (点検 E-1): after a deploy of the default config, run the production run-throughs
// (apps/web/test/prod-suite.mjs: prod-check, lock → unlock, /mcp) and fail the deploy with 1 when one fails;
// --report puts a task for the worker on the progress board. Only on the operator's checkout (the keeper
// above sits next to it) or with CAP_DEPLOY_PRODCHECK=1; CAP_DEPLOY_SKIP_PRODCHECK=1 skips it. The suite is the
// operator's own tool: a checkout without the file skips this.
const defaultConfig = !extra.includes("--dry-run") && !extra.includes("--config") && !extra.includes("--env");
const suite = join(project, "apps", "web", "test", "prod-suite.mjs");
if (defaultConfig && existsSync(suite) && process.env.CAP_DEPLOY_SKIP_PRODCHECK !== "1" && (existsSync(keeper) || process.env.CAP_DEPLOY_PRODCHECK === "1")) {
  console.log("deploy: running the production run-throughs (prod-suite.mjs)");
  const s = spawnSync(process.execPath, [suite, "--report"], { stdio: "inherit" });
  if (s.status !== 0) {
    console.error(`deploy: the version ${sha} is out, but the production run-throughs failed (a task was added); see the lines above`);
    process.exit(1);
  }
  console.log("deploy: the production run-throughs passed");
}
