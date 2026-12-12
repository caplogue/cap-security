// docs/DESIGN.md "Authorization rules" is the written form of who may call each route (ASVS V8.1.2–V8.1.4, #1482):
// every route in src/routes/*.ts must have a row there, so a new route cannot be added without its rule.
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const doc = readFileSync(join(here, "..", "..", "..", "docs", "DESIGN.md"), "utf8");
const section = doc.slice(doc.indexOf("## Authorization rules"));
const dir = join(here, "..", "src", "routes");

/** "METHOD /path" of every app.get/post/put/patch/delete in src/routes, with the loops over paths expanded. */
function routes(): string[] {
  const out: string[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
    const src = readFileSync(join(dir, f), "utf8");
    const base = /const BASE = "([^"]+)"/.exec(src)?.[1] ?? "";
    for (const m of src.matchAll(/app\.(get|post|put|patch|delete)\(\s*[`"]([^`"]+)[`"]/g)) {
      const method = m[1]!.toUpperCase();
      const path = m[2]!.replace("${BASE}", base);
      const loop = /\$\{(\w+)\}/.exec(path);
      if (!loop) { out.push(`${method} ${path}`); continue; }
      // for (const action of ["disable", "enable"] as const) app.post(`/api/aliases/:id/${action}`, …)
      const list = new RegExp(`for \\(const ${loop[1]} of \\[([^\\]]+)\\]`).exec(src)?.[1] ?? "";
      for (const v of list.matchAll(/"([^"]+)"/g)) out.push(`${method} ${path.replace(loop[0], v[1]!)}`);
    }
    // for (const [path, toTrash] of [["/api/items/:id/trash", true], …]) app.post(path, …)
    if (/app\.post\(path,/.test(src)) for (const m of src.matchAll(/\["(\/api\/[^"]+)", (?:true|false)\]/g)) out.push(`POST ${m[1]}`);
  }
  return out;
}

describe("docs/DESIGN.md authorization rules", () => {
  it("has the three tables", () => {
    for (const s of ["### A. Route table", "### B. Field-level rules", "### C. Context (environment) attributes"]) expect(section).toContain(s);
  });
  it("lists every route of src/routes", () => {
    const all = routes();
    expect(all.length).toBeGreaterThan(80);
    expect(all.filter((r) => !section.includes(`| \`${r}\` |`))).toEqual([]);
  });
});
