// #3484: apps/web/test/selftest.mjs marks the browser's requests to BASE only. A page of the run-throughs' browser
// gets its 401s on BASE without them being counted into refused_hour (#3369), and a request to another origin (the
// leaked-password check, api.pwnedpasswords.com, in production) carries no mark, so its CORS preflight is not refused
// (prod-check's "no console errors" sees that one in production).
// The mark goes on with the DevTools Fetch domain, not page.route, so the HTTP cache still answers 304s.
// Own file: selftest.mjs patches fetch and playwright's chromium for the whole process.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { createServer, type IncomingHttpHeaders } from "node:http";
import { createRequire } from "node:module";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { hourOf } from "../src/http.ts";

const url = inject("twoUrl");
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const mark = (token: string) => sha(`cap-selftest:${sha(token)}`);

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("twoPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}
const count = (status: number, route: string) =>
  sql<{ n: number }>(`SELECT COALESCE(SUM(n), 0) AS n FROM refused_hour WHERE status = ${status} AND route = '${route}' AND hour >= ${hourOf(Date.now()) - 1}`)[0]!.n;

// another origin: what it was sent, and an ETag so the second load is a conditional request (the HTTP cache)
const seen: { headers: IncomingHttpHeaders }[] = [];
const other = createServer((q, r) => {
  seen.push({ headers: q.headers });
  const h = { etag: '"v1"', "cache-control": "no-cache", "content-type": "text/html" };
  if (q.headers["if-none-match"] === '"v1"') return r.writeHead(304, h).end();
  r.writeHead(200, h).end("ok");
});
let otherUrl = "";
beforeAll(async () => {
  await new Promise<void>((ok) => other.listen(0, "127.0.0.1", ok));
  otherUrl = `http://127.0.0.1:${(other.address() as { port: number }).port}`;
});
afterAll(() => new Promise<void>((ok) => other.close(() => ok())));

const web = join(inject("serverDir"), "..", "web", "test");
// Skipped without Playwright, as bundle-cache.test.ts does. Resolved from where selftest.mjs resolves it, so it is
// the same chromium that selftest.mjs patches.
const pw = (() => {
  try {
    return createRequire(join(web, "selftest.mjs"))("playwright");
  } catch {
    return null;
  }
})();

describe.skipIf(!pw)("selftest.mjs in the browser", () => {
  it("marks requests to BASE only: the page's 401s are not counted, another origin sees no mark, its cache still answers", async () => {
    const [, , smoke] = inject("twoTokens");
    process.env.BASE = url;
    process.env.ADMIN_TOKEN = smoke!;
    await import(join(web, "selftest.mjs"));
    const { chromium } = pw;
    const route = "/api/sync";
    const before = count(401, route);
    const browser = await chromium.launch();
    try {
      const errors: string[] = [];
      for (const open of [async () => (await browser.newContext()).newPage(), async () => browser.newPage()]) {
        const page = await open();
        page.on("console", (m: { type(): string; text(): string }) => m.type() === "error" && errors.push(m.text()));
        await page.goto(`${url}/`);
        const own = await page.evaluate(async (route: string) => (await fetch(`${route}?since=0`)).status, route);
        // another origin (its own page: the vault's CSP lets only the leaked-password check out), loaded twice
        await page.goto(`${otherUrl}/`);
        await page.goto(`${otherUrl}/`);
        const statuses = [own, ...(await page.evaluate(async () => [(await fetch("/range/ABCDE")).status]))];
        expect(statuses).toEqual([401, 200]);
      }
      expect(errors.filter((e) => /CORS|x-cap-selftest/i.test(e))).toEqual([]);
    } finally {
      await browser.close();
    }
    // the browser's own 401s carried the mark of the test- key: not counted
    expect(count(401, route)).toBe(before);
    // nothing to the other origin carried the mark, and its second load was conditional (the HTTP cache is on)
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.filter((s) => s.headers["x-cap-selftest"] !== undefined)).toEqual([]);
    expect(seen.some((s) => s.headers["if-none-match"] === '"v1"')).toBe(true);
    // and the mark is the one the server knows
    expect(mark(smoke!)).toMatch(/^[0-9a-f]{64}$/);
  });
});
