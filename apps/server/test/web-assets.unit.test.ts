// ASVS V13.4.7 (#1491): the web vault hands out only the file kinds it is made of.
import { readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { servable } from "../src/routes/web.ts";

const dist = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web", "dist");
const files = (d: string): string[] =>
  readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? files(join(d, n)) : ["/" + relative(dist, join(d, n)).split("\\\\").join("/")]));

describe("servable (web vault assets)", () => {
  it("serves every file the web build makes", () => {
    const all = files(dist);
    expect(all.length).toBeGreaterThan(5);
    expect(all.filter((p) => !servable(p))).toEqual([]);
  });
  it("serves pages without an extension", () => {
    for (const p of ["/", "/compare", "/items/abc", "/security/passkeys/"]) expect(servable(p)).toBe(true);
  });
  it("refuses anything else", () => {
    for (const p of ["/app.js.map", "/notes.txt", "/.env", "/.git/config", "/backup.zip", "/index.html.bak", "/other.json", "/x/.htaccess", "/.hidden.js"]) expect(servable(p), p).toBe(false);
  });
});
