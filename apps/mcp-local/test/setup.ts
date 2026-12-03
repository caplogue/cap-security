// Reuses the server's integration setup (wrangler dev + temporary local D1).
// The Worker serves apps/web/dist as static assets, so build it first if missing.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { TestProject } from "vitest/node";
import serverSetup from "../../server/test/setup.ts";

const webDir = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web");

export default async function setup(project: TestProject) {
  if (existsSync(join(webDir, "package.json")) && !existsSync(join(webDir, "dist"))) {
    execFileSync(process.execPath, [join(webDir, "scripts", "build.mjs")], { cwd: webDir, stdio: "pipe" });
  }
  return serverSetup(project);
}
