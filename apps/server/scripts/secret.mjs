// `npm run secret -- put NAME` (the value from stdin) / `delete NAME` / `bulk FILE.json`: change a Secret
// of the deployed Worker without a "version without our mark" alert (src/cloud/versionwatch.ts).
//
// `wrangler secret put` makes a new version with no tag (annotations: workers/triggered_by=secret), and the
// hourly versionwatch mails every untagged version as a possible replacement (2026-12-18 #2434: the
// secret change of #2411 was mailed). This script reads the tag of the version that is serving
// 100% now, refuses unless it is a git sha (an unmarked version is not laundered), makes the new version
// with `wrangler versions secret put|delete|bulk --tag <that sha>` (the code of a secret-only version is
// the deployed version's code) and deploys it. Extra arguments (e.g. --config, --env) go to wrangler.
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const SHA_TAG = /^[0-9a-f]{7,40}$/;

/** The one version serving 100% in `wrangler deployments status --json`, or an error string. */
export function servingVersion(status) {
  const vs = Array.isArray(status?.versions) ? status.versions : [];
  if (vs.length !== 1 || vs[0]?.percentage !== 100 || typeof vs[0]?.version_id !== "string")
    return { error: `the deployment is split over ${vs.length} versions; deploy one version at 100% first` };
  return { id: vs[0].version_id };
}

/** The git mark of `wrangler versions view --json`, or an error string. */
export function markOf(view) {
  const tag = String(view?.annotations?.["workers/tag"] ?? "").trim();
  if (!SHA_TAG.test(tag)) return { error: `the deployed version ${view?.id ?? "?"} has no git mark (tag "${tag}"); deploy with npm run deploy first` };
  return { tag };
}

/** The newest version's id in `wrangler versions list --json` (oldest first). */
export function latestVersion(list) {
  const vs = Array.isArray(list) ? list : [];
  const by = (v) => Date.parse(v?.metadata?.created_on ?? "") || 0;
  return vs.length ? [...vs].sort((a, b) => by(a) - by(b)).at(-1)?.id ?? null : null;
}

/** The new version's id in the output of `wrangler versions secret …`. */
export function newVersionId(text) {
  const m = /Worker Version ID:\s*([0-9a-f-]{36})/i.exec(text) ?? /\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/i.exec(text);
  return m ? m[1] : null;
}

function main() {
  const server = join(dirname(fileURLToPath(import.meta.url)), "..");
  const wrangler = join(server, "..", "..", "node_modules", "wrangler", "bin", "wrangler.js");
  const [op, what, ...extra] = process.argv.slice(2);
  if (!["put", "delete", "bulk"].includes(op) || !what) {
    console.error("usage: npm run secret -- put NAME | delete NAME | bulk FILE.json  [wrangler options]  (put reads the value from stdin)");
    process.exit(1);
  }
  const run = (args, opts = {}) => spawnSync(process.execPath, [wrangler, ...args, ...extra], { cwd: server, encoding: "utf8", ...opts });
  const json = (args) => {
    const r = run([...args, "--json"]);
    if (r.status !== 0) {
      console.error(`secret: wrangler ${args.join(" ")} failed:\n${(r.stderr || r.stdout || "").trim().slice(-600)}`);
      process.exit(1);
    }
    const i = r.stdout.search(/[[{]/);
    return JSON.parse(r.stdout.slice(i));
  };
  const serving = servingVersion(json(["deployments", "status"]));
  if (serving.error) { console.error(`secret: ${serving.error}`); process.exit(1); }
  // wrangler versions secret … copies the newest version, so the newest must be the one serving
  const newest = latestVersion(json(["versions", "list"]));
  if (newest !== serving.id) { console.error(`secret: the newest version ${newest} is not the one serving (${serving.id}); deploy or roll back first`); process.exit(1); }
  const mark = markOf(json(["versions", "view", serving.id]));
  if (mark.error) { console.error(`secret: ${mark.error}`); process.exit(1); }
  const message = `secret:${op} ${what.replace(/^.*[\\/]/, "")} on git:${mark.tag}`;
  console.log(`secret: the new version keeps the mark ${mark.tag} of ${serving.id}`);
  // put reads the value from this process's stdin (never from the command line)
  const made = run(["versions", "secret", op, what, "--tag", mark.tag, "--message", message], { stdio: ["inherit", "pipe", "inherit"] });
  process.stdout.write(made.stdout ?? "");
  if (made.status !== 0) process.exit(made.status ?? 1);
  const id = newVersionId(made.stdout ?? "");
  if (!id) { console.error("secret: could not read the new version's id; deploy it with wrangler versions deploy <id>@100% --yes"); process.exit(1); }
  const d = run(["versions", "deploy", `${id}@100%`, "--yes", "--message", message], { stdio: "inherit" });
  if (d.status !== 0) process.exit(d.status ?? 1);
  console.log(`secret: deployed ${id} (tag ${mark.tag})`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
