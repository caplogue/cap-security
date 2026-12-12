// The operator's legal pages on the vault's own host (src/routes/web.ts legalPage, #1549).
import { describe, expect, it } from "vitest";
import { legalPage } from "../src/routes/web.ts";

const SITE = "https://site.example";
const PAGE =
  '<link rel="canonical" href="https://site.example/legal/"><link rel="icon" href="/favicon.svg">' +
  '<link rel="stylesheet" href="/style.css?v=7"><a href="/compare/">Compare</a><a href="https://other.example/">x</a>';
const asked: string[] = [];
const fake = (async (u: RequestInfo | URL) => {
  const url = String(u);
  asked.push(url);
  if (url.startsWith(`${SITE}/style.css`)) return new Response("body{color:red}");
  if (url === `${SITE}/legal/`) return new Response(PAGE);
  return new Response("", { status: 404 });
}) as typeof fetch;

describe("legal pages", () => {
  it("serves the page with its stylesheet from here and every other link back to the site", async () => {
    const r = await legalPage(SITE, "/legal", "", fake);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("text/html");
    const t = await r.text();
    expect(t).toContain('href="/legal-assets/style.css?v=7"');
    expect(t).toContain(`href="${SITE}/compare/"`);
    expect(t).toContain(`href="${SITE}/favicon.svg"`);
    expect(t).toContain('href="https://site.example/legal/"');
    expect(t).toContain('href="https://other.example/"');
    expect(asked).toContain(`${SITE}/legal/`);
  });

  it("serves the site's stylesheet as css", async () => {
    const r = await legalPage(SITE, "/legal-assets/style.css", "?v=7", fake);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("text/css");
    expect(await r.text()).toBe("body{color:red}");
    expect(asked).toContain(`${SITE}/style.css?v=7`);
  });

  it("sends people to the site when the page cannot be read", async () => {
    const r = await legalPage(SITE, "/terms/", "", fake);
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe(`${SITE}/terms/`);
    const down = await legalPage(SITE, "/privacy/", "", (async () => {
      throw new Error("offline");
    }) as typeof fetch);
    expect(down.status).toBe(302);
    // the security-header middleware adds headers to it: the redirect must take them (was a 500 in production)
    expect(() => down.headers.set("x-test", "1")).not.toThrow();
  });
});
