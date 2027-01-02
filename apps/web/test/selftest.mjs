// The production run-throughs mark their own requests (#3369 / 点検 E-4), so the server does not count their
// refusals (the 401s and 403s they ask for on purpose) into refused_hour, the hourly count the operator alert reads.
//
// Imported for its effect by prod-check.mjs and prod-lib.mjs (prod-lock.mjs, prod-mcp.mjs). With BASE and
// ADMIN_TOKEN set it adds the header x-cap-selftest to every fetch to BASE and to every request to BASE from the
// pages of every browser launched from playwright's chromium (never to another origin, #3484). The value is
// SHA-256("cap-selftest:" + SHA-256(ADMIN_TOKEN)), what apps/server/src/http.ts selftestMark() makes from the hash
// of a test- key of ADMIN_TOKENS: never the key itself, and it opens nothing (it only keeps a count out). A key
// that is not a test- key gives a mark the server ignores.
//
// #5163: so a run against a real server with no ADMIN_TOKEN, or with a key that is not a test- key, would be counted
// after all. It stops here, before its first request (selftest-guard.mjs; CAP_COUNT_OK=1 to run anyway).
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { stopIfCounted } from "./selftest-guard.mjs";

export const SELFTEST_HEADER = "x-cap-selftest";
const sha = (s) => createHash("sha256").update(s).digest("hex");
export const selftestMark = (token) => sha(`cap-selftest:${sha(token)}`);

const base = (process.env.BASE ?? "").replace(/\/$/, "");
const token = process.env.ADMIN_TOKEN ?? "";
stopIfCounted(base, token);
export const selftestHeaders = base && token ? { [SELFTEST_HEADER]: selftestMark(token) } : {};

if (base && token && !globalThis.__capSelftest) {
  globalThis.__capSelftest = true;
  const mark = selftestHeaders[SELFTEST_HEADER];
  const plain = globalThis.fetch;
  globalThis.fetch = (input, init = {}) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith(base + "/")) return plain(input, init);
    const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set(SELFTEST_HEADER, mark);
    return plain(input, { ...init, headers });
  };
  // Browser pages: only requests to BASE get the mark (#3484). extraHTTPHeaders sent it to every origin, so the
  // CORS preflight of api.pwnedpasswords.com (the leaked-password check) was refused and showed as a console error.
  // page.route / context.route would also do it, but they turn off the HTTP cache (prod-check's 304s and the
  // #3358 timings would change), so the mark goes on with the DevTools Fetch domain, matched to BASE only:
  // the request still goes through the browser's cache as before.
  const pattern = base.replace(/[\\*?]/g, "\\$&") + "/*";
  const { chromium } = createRequire(import.meta.url)("playwright");
  const launch = chromium.launch.bind(chromium);
  chromium.launch = async (...a) => {
    const browser = await launch(...a);
    const newContext = browser.newContext.bind(browser);
    browser.newContext = async (o) => {
      const ctx = await newContext(o);
      const marking = new WeakMap();
      const markPage = (page) => {
        if (!marking.has(page)) {
          marking.set(page, (async () => {
            const s = await ctx.newCDPSession(page);
            s.on("Fetch.requestPaused", (e) => {
              const headers = Object.entries(e.request.headers)
                .filter(([name]) => name.toLowerCase() !== SELFTEST_HEADER)
                .map(([name, value]) => ({ name, value }));
              headers.push({ name: SELFTEST_HEADER, value: mark });
              s.send("Fetch.continueRequest", { requestId: e.requestId, headers }).catch(() => {});
            });
            await s.send("Fetch.enable", { patterns: [{ urlPattern: pattern, requestStage: "Request" }] });
          })().catch(() => {}));
        }
        return marking.get(page);
      };
      ctx.on("page", markPage); // popups and window.open
      const newPage = ctx.newPage.bind(ctx);
      ctx.newPage = async () => {
        const page = await newPage();
        await markPage(page);
        return page;
      };
      return ctx;
    };
    // browser.newPage() makes its context with browser.newContext(), so it is marked the same way
    return browser;
  };
}
