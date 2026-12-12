// ASVS V1.2.1 (#1455): values put into the confirmation pages are escaped.
import { describe, expect, it } from "vitest";
import { escHtml, page } from "../src/destcheck.ts";

describe("escHtml", () => {
  it("turns markup characters into references", () => {
    expect(escHtml(`<b>"x" & 'y'</b>`)).toBe("&lt;b&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/b&gt;");
  });
  it("leaves plain text alone", () => {
    expect(escHtml("CAP SECURITY 確認")).toBe("CAP SECURITY 確認");
  });
});

describe("confirmation page", () => {
  it("an app name with <b> shows as text, not markup", () => {
    const appName = "<b>Evil</b>";
    const html = page(appName, `<h1>${escHtml(appName)}</h1>`);
    expect(html).toContain("<title>&lt;b&gt;Evil&lt;/b&gt;</title>");
    expect(html).toContain("<h1>&lt;b&gt;Evil&lt;/b&gt;</h1>");
    expect(html).not.toContain("<b>Evil</b>");
  });
  it("a token cannot break out of the hidden field", () => {
    const t = `"><script>alert(1)</script>`;
    const field = `<input type="hidden" name="t" value="${escHtml(t)}">`;
    expect(field).toBe(`<input type="hidden" name="t" value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;">`);
  });
});
