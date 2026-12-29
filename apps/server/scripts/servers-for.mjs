// Which test servers a run of the given test files starts (#4697): the same walk as test/wanted.ts,
// with the "reads" lists of test/setup.ts. Prints JSON: {"servers":[...]} or {"servers":null} (= all of them).
//   node scripts/servers-for.mjs test/aasa.test.ts [more files…]     (paths from apps/server)
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { injectedBy } from "../test/wanted.ts";

const server = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = (servers) => { console.log(JSON.stringify({ servers })); process.exit(0); };
const args = process.argv.slice(2);
// a flag, a pattern, a folder: vitest decides the files, so this cannot know (= all)
const files = args.map((a) => resolve(server, a));
if (!args.length || args.some((a) => a.startsWith("-")) || !files.every((f) => existsSync(f) && statSync(f).isFile())) out(null);
const names = injectedBy(files);
if (!names) out(null);
// name → server, from the up("<server>", ["<name>", …] lines of setup.ts; the cloud ones are started in test/cloud/servers.ts
const reads = new Map([["cloudUrl", "cloud"], ["cloudPersist", "cloud"], ["saleUrl", "sale"], ["salePersist", "sale"]]);
const setup = readFileSync(join(server, "test", "setup.ts"), "utf8");
for (const m of setup.matchAll(/\bup\(\s*"([A-Za-z]+)"\s*,\s*\[([^\]]*)\]/g)) for (const k of m[2].matchAll(/"([A-Za-z0-9_]+)"/g)) reads.set(k[1], m[1]);
if (reads.size < 15) out(null); // setup.ts changed its shape: do not guess
out([...new Set([...names].map((n) => reads.get(n)).filter(Boolean))].sort());
