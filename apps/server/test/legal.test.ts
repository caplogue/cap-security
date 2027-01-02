// The operator's legal pages on the vault's own host (src/routes/web.ts legalPage, #1549).
import { describe, expect, it } from "vitest";
import { IOS_APP, legalForIos, legalPage } from "../src/routes/web.ts";

const SITE = "https://site.example";
const PAGE =
  '<link rel="canonical" href="https://site.example/legal/"><link rel="icon" href="/favicon.svg">' +
  '<link rel="stylesheet" href="/style.css?v=7"><a href="/compare/">Compare</a><a href="https://other.example/">x</a>';
// the shape of the public site's pages (caplogue-site: header.pbh with the menu, main, footer.pbf)
const FULL =
  '<link rel="stylesheet" href="/style.css?v=9"><header class="pbh"><a href="/">CAPLOGUE</a><nav class="pb-nav"><a href="/pricing/">料金</a><a href="/compare/">他社と比べる</a></nav></header>' +
  '<main><h1>利用規約</h1><p>販売価格は<a href="/pricing/">料金のページ</a>と<a href="/legal/">特定商取引法に基づく表記</a>のとおり。<a href="/privacy/#cookie">プライバシー</a>・<a href="/contact/">お問い合わせ</a>・<a href="https://site.example/pricing/?p=1">料金</a></p></main>' +
  '<footer class="pbf"><a href="/pricing/">料金</a><a href="/apps/">アプリ</a></footer>';
const asked: string[] = [];
const fakeFull = (async (u: RequestInfo | URL) => (String(u) === `${SITE}/terms/` ? new Response(FULL) : new Response("", { status: 404 }))) as typeof fetch;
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

  it("#3560 inside the iOS app: no site header or footer, no link to the pricing page, the legal pages stay here", async () => {
    const r = await legalPage(SITE, "/terms/", "", fakeFull, { ios: true });
    expect(r.status).toBe(200);
    const t = await r.text();
    expect(t).not.toContain('class="pbh"');
    expect(t).not.toContain('class="pbf"');
    expect(t).not.toContain("pricing");
    expect(t).not.toContain("compare");
    expect(t).not.toContain("/apps/");
    // the text stays, as text
    expect(t).toContain("販売価格は料金のページと");
    expect(t).toContain("・料金</p>");
    expect(t).toContain('<a href="/" data-testid="legal-back">← 保管庫に戻る</a>');
    expect(t).toContain('href="/legal/"');
    expect(t).toContain('href="/privacy/#cookie"');
    expect(t).toContain(`href="${SITE}/contact/"`);
    expect(t).toContain('href="/legal-assets/style.css?v=9"');
  });

  it("#3560 a browser and the Android app get the page as before", async () => {
    const t = await (await legalPage(SITE, "/terms/", "", fakeFull)).text();
    expect(t).toContain('<header class="pbh">');
    expect(t).toContain(`href="${SITE}/pricing/"`);
    expect(t).toContain(`href="${SITE}/legal/"`);
    expect(t).toContain(`<a href="${SITE}/">CAPLOGUE</a>`);
    expect(IOS_APP.test("Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Mobile/15E148 CAPSecurityiOS/0.40.0")).toBe(true);
    for (const ua of ["Mozilla/5.0 (iPhone) Version/18.2 Mobile/15E148 Safari/604.1", "Mozilla/5.0 (Linux; Android 15) Chrome/131 CAPSecurityAndroid/0.40.0"]) expect(IOS_APP.test(ua)).toBe(false);
  });

  it("#5470 the iOS app's links opened in Safari (?app=ios) get the app's copy too", () => {
    expect(legalForIos("Mozilla/5.0 (iPhone) Version/18.2 Mobile/15E148 Safari/604.1", "ios")).toBe(true);
    expect(legalForIos("Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Mobile/15E148 CAPSecurityiOS/0.40.0", undefined)).toBe(true);
    expect(legalForIos("Mozilla/5.0 (iPhone) Version/18.2 Mobile/15E148 Safari/604.1", undefined)).toBe(false);
    expect(legalForIos(undefined, "android")).toBe(false);
  });
});
