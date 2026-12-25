// ASVS V16.1.1・V16.2.3 (#1498): the server logs only where docs/LOGGING.md says.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { OUTBOUND } from "../src/outbound.ts";

const SRC = join(__dirname, "../src");
const doc = readFileSync(join(__dirname, "../../../docs/LOGGING.md"), "utf8");
const files = (d: string): string[] => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? files(join(d, n)) : n.endsWith(".ts") ? [join(d, n)] : []));
const all = files(SRC).map((f) => ({ f: f.slice(SRC.length + 1).replaceAll("\\", "/"), text: readFileSync(f, "utf8") }));

describe("docs/LOGGING.md is the logging inventory", () => {
  it("audit rows are written only by the code the inventory names (audit() in http.ts and three system rows)", () => {
    const writers = all.filter((x) => /INSERT INTO audit\b/.test(x.text)).map((x) => x.f).sort();
    // #3101: cloud/routes/loans.ts expireLoans writes loan_expire for the borrower (it runs from the cron too)
    // an edition without src/cloud/ has no row there; where the directory is, its row is required too
    const hosted = existsSync(join(SRC, "cloud")) ? ["cloud/routes/loans.ts"] : [];
    expect(writers).toEqual([...hosted, "emailcheck.ts", "http.ts", "routes/account.ts"]);
    expect(doc).toContain("D1 table `audit`");
  });

  it("the console methods used are the ones the inventory lists", () => {
    const used = new Set(all.flatMap((x) => [...x.text.matchAll(/\bconsole\.([a-z]+)\(/g)].map((m) => m[1]!)));
    for (const m of used) expect(doc, `console.${m}`).toContain(`console.${m}`);
    expect([...used].every((m) => ["log", "warn", "error"].includes(m))).toBe(true);
  });

  it("no other logging library or log shipping", () => {
    for (const x of all) {
      expect(x.text, x.f).not.toMatch(/from "(pino|winston|bunyan|loglevel|@logtail|@sentry|@datadog|logflare)/);
      expect(x.text, x.f).not.toMatch(/\b(sendBeacon|logpush|tail_consumers)\b/);
    }
    const w = readFileSync(join(__dirname, "../wrangler.jsonc"), "utf8");
    expect(w, "Logpush / tail consumers would be a new destination: add it to LOGGING.md first").not.toMatch(/"(logpush|tail_consumers)"/);
    // Workers Logs (#1624) is in the inventory: Cloudflare's own request line (full URL with ?t= tokens) stays off
    expect(doc).toContain("Cloudflare Workers Logs of this Worker");
    expect(w).toMatch(/"observability": \{[^}]*"invocation_logs": false/);
  });

  it("the log destinations are named in the inventory and exist in the outbound table", () => {
    // the audit export (exoscale) exists only where the hosted edition's backup does
    for (const s of ["mail", "notify", ...("exoscale" in OUTBOUND ? (["exoscale"] as const) : [])] as const) {
      expect(OUTBOUND[s]).toBeDefined();
      expect(doc).toContain(`the \`${s}\` service`);
    }
    expect(doc).toContain("`send_email` binding");
    const csp = /const CSP_REPORT = "([^"]*)"/.exec(readFileSync(join(SRC, "index.ts"), "utf8"))?.[1];
    // an edition that reports nowhere has it empty; the line is still where the inventory says
    expect(csp, "CSP_REPORT in src/index.ts").toBeTypeOf("string");
    expect(doc).toContain("`report-uri` in `src/index.ts`");
  });

  it("retention in the inventory matches the code", () => {
    const w = readFileSync(join(__dirname, "../wrangler.jsonc"), "utf8");
    // the open edition's template leaves the retention to the operator (no default in wrangler.jsonc)
    for (const name of ["AUDIT_RETENTION_DAYS", "AUDIT_IP_DAYS"]) {
      const v = new RegExp(`"${name}": "(\\d+)"`).exec(w)?.[1];
      expect(doc).toContain(v ? `\`${name}\` (default ${v})` : `\`${name}\``);
    }
    expect(readFileSync(join(SRC, "index.ts"), "utf8")).toMatch(/DELETE FROM login_limit WHERE window_start < \?"\)\.bind\(now - 24 \* 60 \* 60 \* 1000\)/);
  });
});
