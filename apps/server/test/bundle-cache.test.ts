// #3350 (speed audit 2026-12-25 P3/D3): /app.js and /app.css are kept by the browser and revalidated by ETag (304),
// and sent gzip-compressed. Pages and the API stay no-store, no-transform. SRI still decides what runs.
import { request } from "node:http";
import { createRequire } from "node:module";
import { describe, expect, inject, it } from "vitest";
import { notModified } from "../src/routes/web.ts";

/** One GET without decoding the body: status, headers and the bytes as sent. */
function raw(url: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; bytes: number }> {
  return new Promise((resolve, reject) => {
    const req = request(url, { headers }, (res) => {
      let bytes = 0;
      res.on("data", (b: Buffer) => (bytes += b.length));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, bytes }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}

describe("app.js and app.css: compressed, revalidated (#3350)", () => {
  it("app.js goes out gzip, at most 0.6 MB, cacheable but checked every time", async () => {
    const r = await raw(`${inject("baseUrl")}/app.js`, { "accept-encoding": "gzip, deflate, br" });
    expect(r.status).toBe(200);
    expect(r.headers["content-encoding"]).toBe("gzip");
    expect(r.bytes).toBeLessThanOrEqual(600_000);
    expect(r.headers["cache-control"]).toBe("no-cache");
    expect(String(r.headers["vary"])).toMatch(/accept-encoding/i);
    expect(r.headers["etag"]).toBeTruthy();
    expect(r.headers["content-security-policy"]).toBeTruthy();
    // decoded, it is the file index.html pins
    const plain = await fetch(`${inject("baseUrl")}/app.js`);
    expect((await plain.text()).length).toBeGreaterThan(1_000_000);
  });

  it("with the ETag it had, the answer is 304 with no body (app.js and app.css)", async () => {
    for (const f of ["/app.js", "/app.css"]) {
      const first = await raw(`${inject("baseUrl")}${f}`, { "accept-encoding": "gzip" });
      const tag = String(first.headers["etag"]);
      const again = await raw(`${inject("baseUrl")}${f}`, { "accept-encoding": "gzip", "if-none-match": tag });
      expect(again.status, f).toBe(304);
      expect(again.bytes, f).toBe(0);
      expect(again.headers["cache-control"], f).toBe("no-cache");
      const other = await raw(`${inject("baseUrl")}${f}`, { "if-none-match": '"nope"' });
      expect(other.status, f).toBe(200);
    }
  });

  it("pages and the API stay no-store, no-transform", async () => {
    for (const p of ["/", "/index.html", "/items", "/sw.js", "/api/health", "/nope.js"]) {
      const r = await raw(`${inject("baseUrl")}${p}`, { "accept-encoding": "gzip", "if-none-match": "*" });
      expect(r.headers["cache-control"], p).toBe("no-store, no-transform");
      expect(r.status, p).not.toBe(304);
    }
  });

  it("the weak comparison of If-None-Match", () => {
    expect(notModified('"a"', '"a"')).toBe(true);
    expect(notModified('W/"a"', '"a"')).toBe(true);
    expect(notModified('"b", W/"a"', 'W/"a"')).toBe(true);
    expect(notModified("*", '"a"')).toBe(true);
    expect(notModified('"b"', '"a"')).toBe(false);
    expect(notModified(null, '"a"')).toBe(false);
    expect(notModified('"a"', null)).toBe(false);
  });
});

// The browser part needs Playwright (preinstalled where the cloud runs these; on a PC without it, the HTTP tests above still run).
const pw = (() => {
  try {
    return createRequire(import.meta.url)("playwright") as typeof import("playwright");
  } catch {
    return null;
  }
})();

describe.skipIf(!pw)("SRI still decides what runs (#3350)", () => {
  it("an app.js that does not match index.html's hash is not run; the kept copy (304) is", async () => {
    const base = inject("baseUrl");
    const browser = await pw!.chromium.launch();
    try {
      const page = await browser.newPage();
      const errors: string[] = [];
      page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
      // a changed copy, as a cache or anything in between might hand out
      // (#4344: index.html names it /app.js?v=<version>)
      await page.route("**/app.js*", async (route) => {
        const res = await route.fetch();
        await route.fulfill({ response: res, body: "window.__tampered = 1;\n" + (await res.text()) });
      });
      await page.goto(base + "/");
      await page.waitForTimeout(1500);
      expect(await page.evaluate(() => (window as unknown as { __tampered?: number }).__tampered)).toBeUndefined();
      // blocked: the page still says "Loading…"
      expect(await page.evaluate(() => document.querySelector("#app")?.textContent?.trim())).toBe("Loading…");
      expect(errors.join("\n")).toMatch(/integrity/i);

      // the real file runs (a fresh page: the blocked module stays failed in the first one), and a reload, which
      // takes the kept copy (#4344: kept for good under its ?v= name, no request), runs it again
      const fresh = await browser.newPage();
      fresh.on("console", (m) => m.type() === "error" && errors.push(m.text()));
      const statuses: number[] = [];
      fresh.on("response", (r) => new URL(r.url()).pathname === "/app.js" && statuses.push(r.status()));
      const ran = () => fresh.waitForFunction(() => document.querySelector("#app")?.textContent?.trim() !== "Loading…", null, { timeout: 15_000 });
      errors.length = 0;
      await fresh.goto(base + "/");
      await ran();
      await fresh.reload();
      await ran();
      expect(statuses.length).toBeGreaterThanOrEqual(1);
      expect(errors.join("\n")).not.toMatch(/integrity/i);
    } finally {
      await browser.close();
    }
  });
});
