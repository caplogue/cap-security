// The local approval page, driven by a real Chromium (#3150). The HTTP-only tests set Origin by hand,
// so they missed that "referrer-policy: no-referrer" makes a browser post the page's own form with
// "Origin: null" — every approval ended in 403. Skipped when Playwright is not installed.
import { createServer, type Server } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ConfirmBroker, type ConfirmRequest } from "../src/confirm.ts";

const require = createRequire(import.meta.url);
function loadPlaywright(): any {
  for (const p of ["playwright", "/opt/node-tools/node_modules/playwright"]) {
    try { return require(p); } catch { /* next */ }
  }
  return null;
}
const pw = loadPlaywright();
const MASTER = "correct horse battery staple";
const verify = async (p: string) => (p === MASTER ? null : "Wrong master password");

describe.skipIf(!pw)("approval page in a real browser", () => {
  let browser: any;
  let evil: Server;
  let evilUrl = "";
  let target = "";
  beforeAll(async () => {
    browser = await pw.chromium.launch();
    // another site that tries to post to the approval page (auto-submitting forms)
    evil = createServer((req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      const form = `<form id=f method=post action="${target}"><input name=action value=approve><input name=password value="${MASTER}"></form><script>f.submit()</script>`;
      if (req.url === "/sandbox") res.end(`<iframe sandbox="allow-forms allow-scripts" srcdoc='${form.replace(/'/g, "&#39;")}'></iframe>`);
      else res.end(form);
    });
    await new Promise<void>((r) => evil.listen(0, "127.0.0.1", () => r()));
    evilUrl = `http://localhost:${(evil.address() as AddressInfo).port}`;
  });
  afterAll(async () => {
    await browser?.close();
    await new Promise<void>((r) => evil.close(() => r()));
  });

  const reqs: ConfirmRequest[] = [
    { kind: "unlock", email: "a@b.test" },
    { kind: "fill", email: "a@b.test", itemId: "i1", title: "Bank", field: "password" },
    { kind: "reveal", email: "a@b.test", itemId: "i1", title: "Bank", field: "password" },
  ];
  for (const r of reqs) {
    it(`${r.kind}: typing the master password on the page and pressing approve goes through (same-origin Origin)`, async () => {
      const b = new ConfirmBroker({ appName: "CAP", now: () => Date.now() });
      try {
        const e = await b.open(r.kind, r, verify);
        const page = await browser.newPage();
        let origin = "";
        page.on("request", (q: any) => { if (q.method() === "POST") origin = q.headers()["origin"] ?? ""; });
        await page.goto(e.url!);
        await page.fill("input[name=password]", MASTER);
        const [resp] = await Promise.all([page.waitForResponse((x: any) => x.request().method() === "POST"), page.click("button[value=approve]")]);
        expect(origin).toBe(new URL(e.url!).origin);
        expect(resp.status()).toBe(200);
        expect(e.state).toBe("approved");
        await page.close();
      } finally {
        await b.close();
      }
    });
  }

  for (const path of ["/", "/sandbox"]) {
    it(`another site posting the form is refused (${path === "/" ? "cross-site Origin" : "Origin: null from a sandboxed frame"})`, async () => {
      const b = new ConfirmBroker({ appName: "CAP", now: () => Date.now() });
      try {
        const e = await b.open("unlock", { kind: "unlock", email: "a@b.test" }, verify);
        target = e.url!;
        const page = await browser.newPage();
        const seen: { status: number; origin: string }[] = [];
        page.on("response", (x: any) => { if (x.request().method() === "POST" && x.url() === target) seen.push({ status: x.status(), origin: x.request().headers()["origin"] ?? "" }); });
        const waitPost = page.waitForResponse((x: any) => x.request().method() === "POST" && x.url() === target);
        await page.goto(evilUrl + path);
        await waitPost;
        expect(seen[0]!.status).toBe(403);
        expect(seen[0]!.origin).toBe(path === "/" ? evilUrl : "null");
        expect(e.state).toBe("pending");
        await page.close();
      } finally {
        await b.close();
      }
    });
  }
});
