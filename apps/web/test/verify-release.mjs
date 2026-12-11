// verify-release.mjs (監査 T-13) against a small local server that serves the
// built web vault: 0 when it serves exactly the release, 1 when build.json or
// a served file differs by one byte, 2 when it cannot check.
//
//   npm run build -w @cap/web && node apps/web/test/verify-release.mjs
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(web, "dist");
const script = join(web, "scripts", "verify-release.mjs");
let failures = 0;
const ok = (cond, msg) => {
  console.log(`${cond ? "PASS" : "FAIL"}  ${msg}`);
  if (!cond) failures++;
};

// what the instance serves: the dist files, with one of them swapped in a test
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
const tmp = mkdtempSync(join(tmpdir(), "cap-verify-"));
const release = join(tmp, "build.json");
writeFileSync(release, files["build.json"]);

/** verify-release.mjs in its own process (async: this process serves the files meanwhile) */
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
  let r = await run("--release", release, "--site", site);
  ok(r.status === 0 && /OK: the instance serves exactly this release/.test(r.out), `the same build: exit 0 (${r.status})`);

  // the release's build.json changed by one byte (one hash digit)
  const text = files["build.json"].toString("utf8");
  const m = /"app\.js": "([0-9a-f])/.exec(text);
  const changed = text.replace(`"app.js": "${m[1]}`, `"app.js": "${m[1] === "0" ? "1" : "0"}`);
  ok(Buffer.byteLength(changed) === Buffer.byteLength(text), "the changed build.json differs in one byte only");
  writeFileSync(release, changed);
  r = await run("--release", release, "--site", site);
  ok(r.status === 1 && /DIFFERS  app\.js/.test(r.out), `a build.json one byte off: exit 1 naming app.js (${r.status})`);
  writeFileSync(release, files["build.json"]);

  // the instance lists honest hashes but serves a changed script
  served = { ...files, "app.js": flip(files["app.js"]) };
  r = await run("--release", release, "--site", site);
  ok(r.status === 1 && /app\.js: the file the instance serves/.test(r.out), `an honest build.json over a changed app.js: exit 1 (${r.status})`);
  r = await run("--release", release, "--site", site, "--no-files");
  ok(r.status === 0, `--no-files compares the lists only (${r.status})`);

  // the instance serves a file the release does not know
  served = { ...files, "build.json": Buffer.from(JSON.stringify({ ...JSON.parse(text), "extra.js": "0".repeat(64) })) };
  r = await run("--release", release, "--site", site, "--no-files");
  ok(r.status === 1 && /extra\.js: listed by the instance, not in the release/.test(r.out), `an extra file on the instance: exit 1 (${r.status})`);
  served = { ...files };

  // cannot check
  r = await run("--release", join(tmp, "missing.json"), "--site", site);
  ok(r.status === 2, `a missing release file: exit 2 (${r.status})`);
  r = await run("--site", site);
  ok(r.status === 2, `no --release: exit 2 (${r.status})`);
  writeFileSync(join(tmp, "bad.json"), JSON.stringify({ "app.js": "not a hash" }));
  r = await run("--release", join(tmp, "bad.json"), "--site", site);
  ok(r.status === 2, `a release that is not a build.json: exit 2 (${r.status})`);
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
}
console.log(failures ? `\n${failures} check(s) failed` : "\nall verify-release checks passed");
process.exit(failures ? 1 : 0);
