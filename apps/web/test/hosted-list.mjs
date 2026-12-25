// hosted-list.mjs (監査 T-13) against a small local server that serves the built web vault: the list of
// the hosted instance is taken only when the instance serves the operator's own build. 0 and the list
// written when it does; 1 and nothing written when its build.json or a file it serves differs by one byte.
//
//   npm run build -w @cap/web && node apps/web/test/hosted-list.mjs
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(web, "dist");
const script = join(web, "scripts", "hosted-list.mjs");
let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

const files = Object.fromEntries(readdirSync(dist).filter((f) => !f.endsWith(".map")).map((f) => [f, readFileSync(join(dist, f))]));
let served = { ...files };
const server = createServer((req, res) => {
  const name = req.url === "/" ? "index.html" : decodeURIComponent(req.url.slice(1).split("?")[0]);
  const b = served[name];
  if (!b) return res.writeHead(404).end();
  res.writeHead(200).end(b);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const site = `http://127.0.0.1:${server.address().port}`;
const tmp = mkdtempSync(join(tmpdir(), "cap-hosted-test-"));
const build = join(tmp, "build.json");
writeFileSync(build, files["build.json"]);
const out = join(tmp, "build-hosted.json");
const sha = (b) => createHash("sha256").update(b).digest("hex");

const run = (...extra) =>
  new Promise((resolve) =>
    execFile(process.execPath, [script, ...extra], { encoding: "utf8" }, (err, stdout, stderr) => resolve({ status: err ? err.code : 0, out: stdout + stderr })),
  );
const flip = (b, at = 10) => {
  const c = Buffer.from(b);
  c[at] ^= 1;
  return c;
};

try {
  // the operator's build is what the instance serves (deploy.mjs: --build; the workflow: --expect)
  let r = await run("--site", site, "--build", build, "--out", out);
  ok(r.status === 0 && existsSync(out) && readFileSync(out).equals(files["build.json"]), `the operator's build: exit 0, the list written (${r.status})`);
  rmSync(out, { force: true });
  r = await run("--site", site, "--expect", sha(files["build.json"]), "--out", out);
  ok(r.status === 0 && existsSync(out), `--expect with the build's SHA-256: exit 0 (${r.status})`);
  rmSync(out, { force: true });

  // the instance lists one hash digit off: not the operator's build
  const text = files["build.json"].toString("utf8");
  const m = /"app\.js": "([0-9a-f])/.exec(text);
  served = { ...files, "build.json": Buffer.from(text.replace(`"app.js": "${m[1]}`, `"app.js": "${m[1] === "0" ? "1" : "0"}`)) };
  r = await run("--site", site, "--build", build, "--out", out);
  ok(r.status === 1 && !existsSync(out) && /not signed/.test(r.out), `a build.json one byte off: exit 1, nothing written (${r.status})`);

  // the instance hands out the operator's build.json over a changed app.js
  served = { ...files, "app.js": flip(files["app.js"]) };
  r = await run("--site", site, "--expect", sha(files["build.json"]), "--out", out);
  ok(r.status === 1 && !existsSync(out) && /app\.js: the file the instance serves/.test(r.out), `an honest build.json over an app.js one byte off: exit 1, nothing written (${r.status})`);
  served = { ...files };

  // cannot check
  r = await run("--site", site, "--expect", "abc");
  ok(r.status === 2, `--expect that is not a SHA-256: exit 2 (${r.status})`);
  r = await run("--site", "http://example.com", "--build", build);
  ok(r.status === 2, `a plain-http instance: exit 2 (${r.status})`);
  r = await run("--site", site);
  ok(r.status === 2, `neither --build nor --expect: exit 2 (${r.status})`);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall hosted-list checks passed");
process.exit(failures ? 1 : 0);
