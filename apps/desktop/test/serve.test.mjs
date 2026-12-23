// v0.33: the desktop app answers the vault's own files from inside the app.
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { cspWeb, HEADERS, loadBundle, respond, route } from "../src/serve.mjs";

const O = "https://vault.example.com";
function bundleDir(files, tamper) {
  const d = mkdtempSync(join(tmpdir(), "cap-desk-"));
  const m = {};
  for (const [n, b] of Object.entries(files)) {
    writeFileSync(join(d, n), b);
    m[n] = createHash("sha256").update(b).digest("hex");
  }
  if (tamper) writeFileSync(join(d, tamper), "changed");
  writeFileSync(join(d, "build.json"), JSON.stringify(m));
  return d;
}
const files = { "index.html": "<!doctype html>", "app.js": "x", "app.css": "y", "sw.js": "z" };

describe("desktop bundle", () => {
  it("loads a bundle whose files match build.json", () => {
    const b = loadBundle(bundleDir(files));
    expect([...b.files.keys()].sort()).toEqual(["app.css", "app.js", "index.html", "sw.js"]);
  });

  it("refuses a changed or missing file", () => {
    expect(() => loadBundle(bundleDir(files, "app.js"))).toThrow(/changed: app.js/);
    const d = bundleDir(files);
    writeFileSync(join(d, "build.json"), JSON.stringify({ "index.html": "0", "app.js": "0", "gone.js": "0" }));
    expect(() => loadBundle(d)).toThrow();
    const e = bundleDir(files);
    writeFileSync(join(e, "build.json"), JSON.stringify({ "../x": "0" }));
    expect(() => loadBundle(e)).toThrow(/bad file name/);
  });

  it("answers the vault's files locally and sends the rest to the network", () => {
    const b = loadBundle(bundleDir(files));
    const r = (url, method = "GET", navigate = false) => route(b, O, { url: O + url, method, navigate });
    expect(r("/")).toEqual({ local: "index.html" });
    expect(r("/app.js")).toEqual({ local: "app.js" });
    expect(r("/app.js", "HEAD")).toEqual({ local: "app.js" });
    expect(r("/app.js", "POST")).toEqual({ network: true });
    expect(r("/api/sync")).toEqual({ network: true });
    expect(r("/api/x", "GET", true)).toEqual({ network: true });
    expect(r("/mcp")).toEqual({ network: true });
    expect(r("/build.json")).toEqual({ network: true });
    for (const p of ["/verify-email", "/verify-destination", "/turnstile", "/.well-known/security.txt"]) expect(r(p, "GET", true)).toEqual({ network: true });
    expect(r("/somewhere", "GET", true)).toEqual({ local: "index.html" });
    expect(r("/nothing.png")).toEqual({ network: true });
    expect(route(b, O, { url: "https://api.pwnedpasswords.com/range/ABCDE", method: "GET", navigate: false })).toEqual({ network: true });
    expect(route(b, O, { url: "https://vault.example.com.evil.test/app.js", method: "GET", navigate: false })).toEqual({ network: true });
  });

  it("sends the server's security headers with the local files", async () => {
    const b = loadBundle(bundleDir(files));
    const res = respond(b, "app.js", "GET");
    for (const [k, v] of Object.entries(HEADERS)) expect(res.headers.get(k)).toBe(v);
    expect(res.headers.get("content-type")).toMatch(/javascript/);
    expect(await res.text()).toBe("x");
    expect(await respond(b, "index.html", "HEAD").text()).toBe("");
  });

  it("uses the same CSP as the server", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(join(import.meta.dirname, "..", "..", "server", "src", "index.ts"), "utf8");
    // the checkout may have CRLF line ends; the server adds where violations are reported
    // (report-uri / report-to, #1266), which the app does not send: compare the rules themselves
    // the server builds it with cspWeb(turnstileOrigin) (MASVS-PLATFORM-2): without a Turnstile origin frame-src is 'self'
    const m = src.replace(/\r\n/g, "\n").match(/const cspWeb = \(turnstileOrigin: string\) =>\s*([\s\S]*?)\s*\/\/ violations/)[1];
    const rules = (csp) => csp.split(";").map((x) => x.trim()).filter((x) => x && !/^report-(uri|to)\b/.test(x));
    const server = [...m.matchAll(/"([^"]*)"|`([^`]*)`/g)]
      .map((x) => x[1] ?? x[2].replace("${turnstileOrigin || \"'self'\"}", "'self'"))
      .join("");
    expect(rules(HEADERS["content-security-policy"])).toEqual(rules(server));
  });
});

describe("desktop CSP frame-src (#2482)", () => {
  const frameSrc = (csp) => csp.split(";").map((x) => x.trim()).find((x) => x.startsWith("frame-src "));
  it("names the server's Turnstile origin written at build time", async () => {
    const d = bundleDir(files);
    writeFileSync(join(d, "turnstile.txt"), "https://check.example.com\n");
    const b = loadBundle(d);
    expect(b.turnstileOrigin).toBe("https://check.example.com");
    const csp = respond(b, "index.html", "GET").headers.get("content-security-policy");
    expect(frameSrc(csp)).toBe("frame-src https://check.example.com");
  });
  it("stays 'self' without a Turnstile origin", () => {
    const b = loadBundle(bundleDir(files));
    expect(frameSrc(respond(b, "index.html", "GET").headers.get("content-security-policy"))).toBe("frame-src 'self'");
  });
  it("never lets a wildcard, a path or another scheme into frame-src", () => {
    for (const bad of ["*", "https://*.example.com", "https://check.example.com/x", "http://check.example.com", "https://a.com https://b.com", "javascript:x"]) {
      expect(frameSrc(cspWeb(bad))).toBe("frame-src 'self'");
    }
  });
});
