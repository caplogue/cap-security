// Runs the hosted edition's browser test (test/cloud/e2e.mjs) when this checkout has it; the open edition has none.
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const file = join(dirname(fileURLToPath(import.meta.url)), "cloud", "e2e.mjs");
if (existsSync(file)) await import(pathToFileURL(file).href);
