// npm test: on the Windows laptop the run goes to another machine when the helper is there (one run takes
// about 6.5 GB; two at once took the whole laptop down on 2026-12-24). Everywhere else it runs right here.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const server = join(dirname(fileURLToPath(import.meta.url)), "..");
const crew = join(server, "..", "..", "..", "_claude", "pc-scripts", "fleet", "captest.py");
const args = process.argv.slice(2);
const run = (cmd, a, shell = false) => {
  const r = spawnSync(cmd, a, { cwd: server, stdio: "inherit", shell });
  if (r.error) throw r.error;
  return r.status ?? 1;
};

if (process.platform === "win32" && !process.env.CAP_TEST_HERE && existsSync(crew)) process.exit(run("python", [crew, ...args]));
const built = run("npm run build:web", [], true);
process.exit(built || run(process.execPath, [join(server, "..", "..", "node_modules", "vitest", "vitest.mjs"), "run", ...args]));
