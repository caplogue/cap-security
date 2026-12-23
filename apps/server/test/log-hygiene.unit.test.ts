// What may reach the Worker logs (ASVS V14.1.2・V14.2.4・#1492; SEC-003-isms/05-assets.md「機密度ごとの保護要件」).
// High data (secrets, ciphertext, keys, codes, message bodies) and personal data (email, IP, user agent)
// never go to console.*: logs carry counts, ids made by us and short error messages only.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("../src", import.meta.url)); // .pathname gives /C:/… on Windows
const walk = (d: string): string[] =>
  readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : n.endsWith(".ts") ? [join(d, n)] : []));
const FORBIDDEN =
  /\b(email|emails|password|passwd|body|ip|ua|recovery\w*|wrapped\w*|totp\w*|code|codes|secret|pepper|destination|address|cookie|authorization|bearer)\b/i;
// Reviewed exceptions: file:line text → why it is fine.
const ALLOWED: Record<string, string> = {
  'console.error("ops:", subject, text.slice(0, 300));': "src/cloud/alert.ts: the operator's own alert text, also mailed to admin@",
};

/** console.* calls whose arguments (outside plain string text) name sensitive data. */
export function suspects(src: string): string[] {
  return src
    .split("\n")
    .filter((l) => /console\.(log|error|warn|info|debug)\(/.test(l))
    .filter((l) => {
      const args = l
        .slice(l.indexOf("console."))
        .replace(/`(?:[^`\\]|\\.)*`/g, (t) => (t.match(/\$\{[^}]*\}/g) ?? []).join(" ")) // keep ${…} of templates
        .replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""');
      return FORBIDDEN.test(args);
    })
    .map((l) => l.trim());
}

describe("log hygiene", () => {
  it("no console.* call in src logs sensitive or personal data", () => {
    const found = walk(root).flatMap((f) => suspects(readFileSync(f, "utf8")).filter((l) => !ALLOWED[l]).map((l) => `${relative(root, f)}: ${l}`));
    expect(found).toEqual([]);
  });
  it("catches a log of an email or an IP, also inside a template", () => {
    expect(suspects('console.log("signup", email);')).toHaveLength(1);
    expect(suspects("console.warn(`from ${ip}`);")).toHaveLength(1);
    expect(suspects('console.log("email sent", n);')).toHaveLength(0);
  });
});
