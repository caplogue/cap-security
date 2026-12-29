// Which servers a test run needs (test/setup.ts). No side effects here: the unit test imports it.
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import type { TestProject } from "vitest/node";

/**
 * #4693: one test file used to start all eleven `wrangler dev` (about 5 GB on the machine that runs it).
 * When the run names its files (`npm test -w @cap/server -- test/aasa.test.ts`), only the servers those
 * files read are started: the files, and what they import by a relative path, are searched for
 * `inject("<name>")`. A run of everything (no file given), CAP_TEST_ALL_SERVERS=1, or anything this
 * cannot work out (no file list from vitest, an inject() whose name is not a plain string) starts all.
 * @returns the names the run reads, or null for "start every server"
 */
export async function wantedValues(project: TestProject): Promise<Set<string> | null> {
  if (process.env.CAP_TEST_ALL_SERVERS) return null;
  const filters = (project.vitest as unknown as { filenamePattern?: string[] }).filenamePattern;
  if (!Array.isArray(filters) || !filters.length) return null;
  let files: string[];
  try {
    const found = await project.globTestFiles(filters);
    files = [...found.testFiles, ...(found.typecheckTestFiles ?? [])];
  } catch {
    return null;
  }
  if (!files.length) return null;
  return injectedBy(files);
}

/** The names given to inject() in these files and in the files they import by a relative path (null: one is not a plain string). */
export function injectedBy(files: string[]): Set<string> | null {
  const names = new Set<string>();
  const seen = new Set<string>();
  const queue = [...files];
  const tries = ["", ".ts", ".mts", ".tsx", ".mjs", ".js", "/index.ts"];
  while (queue.length) {
    const f = queue.pop()!;
    if (seen.has(f)) continue;
    seen.add(f);
    let src: string;
    try {
      // without the comments (they talk about inject() too); "//" after a colon is a URL in a string, not a comment
      src = readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
    } catch {
      continue;
    }
    // vitest's inject only: a file that does not import from "vitest" has some other inject (src/ has none today), as has `x.inject(`
    const usesVitest = /from\s*["']vitest["']/.test(src);
    for (const m of usesVitest ? src.matchAll(/(?<![.\w$])inject\(\s*([^)]*?)\s*\)/g) : []) {
      const lit = /^(["'`])([A-Za-z0-9_]+)\1$/.exec(m[1]!);
      if (!lit) return null;
      names.add(lit[2]!);
    }
    for (const m of src.matchAll(/(?:from\s*|import\s*\(\s*|import\s+)(["'])(\.{1,2}\/[^"']+)\1/g)) {
      const base = join(dirname(f), m[2]!);
      // "./x.js" in a .ts file means x.ts
      const hit = [...tries.map((t) => base + t), base.replace(/\.m?js$/, ".ts"), base.replace(/\.mjs$/, ".mts")].find((c) => existsSync(c) && statSync(c).isFile());
      if (hit) queue.push(hit);
    }
  }
  return names;
}
