// docs/THREAT_MODEL.md "C18. Authentication pathways" lists every way in (ASVS V6.1.3, #1468): every route in
// src/**/*.ts that does not go through requireSession must be named there, so a new entrance cannot be added
// without its factors, limits, lifetime and notice written next to the others.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const doc = readFileSync(join(here, "..", "..", "..", "docs", "THREAT_MODEL.md"), "utf8");
const start = doc.indexOf("## C18. Authentication pathways");
const section = doc.slice(start, doc.indexOf("# Part II", start));
const src = join(here, "..", "src");

const files = (d: string): string[] =>
  readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? files(p) : n.endsWith(".ts") && !n.includes(".test.") ? [p] : [];
  });

/** Path constants used in place of a literal (EMAIL_PATH = "/verify-email", BASE = "/api/scim/v2", …). */
const consts = new Map<string, string>();
for (const f of files(src)) for (const m of readFileSync(f, "utf8").matchAll(/const (\w+) = "(\/[^"]*)"/g)) consts.set(m[1]!, m[2]!);

/** Paths of app.get/post/put/patch/delete routes without requireSession (or its alias `gone`), and not the admin API. */
function openRoutes(): string[] {
  const out: string[] = [];
  for (const f of files(src)) {
    for (const line of readFileSync(f, "utf8").split("\n")) {
      const m = /app\.(get|post|put|patch|delete)\(\s*(?:[`"]([^`"]+)[`"]|(\w+))/.exec(line);
      if (!m || /requireSession|\bgone\b/.test(line)) continue;
      const path = (m[2] ?? consts.get(m[3]!) ?? m[3]!).replace(/\$\{(\w+)\}/g, (_, k: string) => consts.get(k) ?? k);
      out.push(path);
    }
  }
  return [...new Set(out)];
}

describe("docs/THREAT_MODEL.md C18 authentication pathways", () => {
  it("has the three tables", () => {
    expect(start).toBeGreaterThan(0);
    for (const s of ["### A. Pathways", "### B. Operator and machine pathways", "### C. Links and public pages"]) expect(section).toContain(s);
  });
  it("names every route that does not go through requireSession", () => {
    const all = openRoutes();
    expect(all.length).toBeGreaterThan(30);
    const missing = all.filter((p) => {
      if (p.startsWith("/api/admin/")) return !section.includes("`/api/admin/*`");
      if (p.startsWith("/api/scim/v2/")) return !section.includes("`/api/scim/v2/*`");
      // "/api/recovery/stage" may be written as "/stage" after "/api/recovery/start"
      return !section.includes(p) && !(p.startsWith("/api/recovery/") && section.includes(`\`${p.slice("/api/recovery".length)}\``));
    });
    expect(missing).toEqual([]);
  });
});
