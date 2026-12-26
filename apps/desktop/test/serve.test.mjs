// v0.33: the desktop app answers the vault's own files from inside the app.
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { lockGate, LOCK_RELOAD_MAX_MS } from "../src/lockgate.mjs";
import { cspWeb, HEADERS, loadBundle, notFound, pageLabel, pageLine, respond, route, WORLDID_BRIDGE } from "../src/serve.mjs";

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
    const r = (url, method = "GET") => route(b, O, { url: O + url, method });
    expect(r("/")).toEqual({ local: "index.html" });
    expect(r("/app.js")).toEqual({ local: "app.js" });
    expect(r("/app.js", "HEAD")).toEqual({ local: "app.js" });
    expect(r("/app.js", "POST")).toEqual({ network: true });
    expect(r("/api/sync")).toEqual({ network: true });
    expect(r("/api/x")).toEqual({ network: true });
    expect(r("/api")).toEqual({ network: true });
    expect(r("/mcp")).toEqual({ network: true });
    expect(r("/build.json")).toEqual({ network: true });
    for (const p of ["/verify-email", "/verify-destination", "/turnstile", "/.well-known/security.txt"]) expect(r(p)).toEqual({ network: true });
    expect(route(b, O, { url: "https://api.pwnedpasswords.com/range/ABCDE", method: "GET" })).toEqual({ network: true });
    expect(route(b, O, { url: "https://vault.example.com.evil.test/app.js", method: "GET" })).toEqual({ network: true });
  });

  // #3348: the reload after a lock is at /items. Whether the request says "navigate" must not matter:
  // route() does not take that flag any more, and no page of the vault's origin goes to the server.
  it("answers every screen of the vault with the app's own page, by the path alone", () => {
    const b = loadBundle(bundleDir(files));
    const r = (url, method = "GET") => route(b, O, { url: O + url, method });
    for (const p of ["/items", "/items/", "/security/passkeys", "/items/abc", "/items/abc?x=1", "/sharing/vaults/9f3c", "/somewhere", "/passkey"]) {
      expect(r(p)).toEqual({ local: "index.html" });
      expect(r(p, "HEAD")).toEqual({ local: "index.html" });
    }
    // a flag passed by an old caller changes nothing
    expect(route(b, O, { url: O + "/items", method: "GET", navigate: false })).toEqual({ local: "index.html" });
    expect(route.toString()).not.toMatch(/navigate/);
  });

  it("answers a file name it does not have with 404, without the network", async () => {
    const b = loadBundle(bundleDir(files));
    const r = (url, method = "GET") => route(b, O, { url: O + url, method });
    for (const p of ["/nope.js", "/nothing.png", "/items/old.css", "/app.js.map", "/%E0%A4%A"]) expect(r(p)).toEqual({ missing: true });
    expect(r("/nope.js", "HEAD")).toEqual({ missing: true });
    const res = notFound(b);
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("");
    for (const [k, v] of Object.entries(HEADERS)) expect(res.headers.get(k)).toBe(v);
  });

  it("writes the screen's name to the log, never an item's id", () => {
    const b = loadBundle(bundleDir(files));
    const line = (url, method = "GET") => pageLine(O, { url: O + url, method }, route(b, O, { url: O + url, method }));
    expect(line("/")).toBe("page / local");
    expect(line("/items")).toBe("page /items local");
    expect(line("/items/0b6f3c1e-77aa-4c1d-9a51-2f0d6b1c9e10")).toBe("page /items/* local");
    expect(line("/items/abc")).toBe("page /items/* local");
    expect(line("/items/new?type=login")).toBe("page /items/new local");
    expect(line("/security/passkeys")).toBe("page /security/passkeys local");
    expect(line("/sharing/vaults/9f3c")).toBe("page /sharing/vaults/* local");
    expect(line("/support/T-123")).toBe("page /support/* local");
    expect(line("/Secret-Thing/x")).toBe("page /*/* local");
    expect(line("/a/b/c/d/e")).toBe("page /a/*/* local");
    expect(line("/verify-email?token=abc")).toBe("page /verify-email network");
    expect(pageLabel("/items/abc")).toBe("/items/*");
    // files, API calls, other origins and other methods leave no line
    for (const p of ["/app.js", "/nope.js", "/api/sync", "/api", "/build.json"]) expect(line(p)).toBe(null);
    expect(line("/items", "POST")).toBe(null);
    expect(pageLine(O, { url: "https://other.example/items", method: "GET" }, { network: true })).toBe(null);
    for (const p of ["/items/abc", "/items/0b6f3c1e", "/sharing/vaults/9f3c", "/support/T-123?k=v"]) expect(line(p)).not.toMatch(/abc|0b6f|9f3c|T-123|k=v/);
  });
});

describe("lock reload gate (#3348)", () => {
  it("reloads once when the lock comes twice, 30 ms apart", () => {
    let t = 1_000_000;
    let reloads = 0;
    const logged = [];
    const gate = lockGate({ now: () => t });
    const lockNow = (reason) => {
      if (!gate.begin()) return void logged.push(`${reason} (reload already under way)`);
      logged.push(reason);
      reloads++;
    };
    lockNow("lock-screen");
    t += 30;
    lockNow("lock-screen");
    expect(reloads).toBe(1);
    expect(logged).toEqual(["lock-screen", "lock-screen (reload already under way)"]);
    // the reloaded page is there: the next lock reloads again
    gate.done();
    t += 5;
    lockNow("tray");
    expect(reloads).toBe(2);
  });

  it("never holds a lock off for long: a reload that does not report back stops counting", () => {
    let t = 0;
    const gate = lockGate({ now: () => t });
    expect(gate.begin()).toBe(true);
    t = LOCK_RELOAD_MAX_MS - 1;
    expect(gate.begin()).toBe(false);
    t = LOCK_RELOAD_MAX_MS;
    expect(gate.begin()).toBe(true);
    // a clock that went back does not hold it off either
    t = -10;
    expect(gate.begin()).toBe(true);
  });

  it("the app's lockNow goes through the gate and the page events open it", async () => {
    const { readFileSync } = await import("node:fs");
    const src = readFileSync(join(import.meta.dirname, "..", "src", "main.mjs"), "utf8");
    const fn = src.slice(src.indexOf("function lockNow("), src.indexOf("function showWindow("));
    expect(fn.indexOf("lockReload.begin()")).toBeGreaterThan(-1);
    expect(fn.indexOf("lockReload.begin()")).toBeLessThan(fn.indexOf("reloadIgnoringCache()"));
    expect(src.match(/lockReload\.done\(\)/g).length).toBeGreaterThanOrEqual(4);
    // protocol.handle no longer guesses whether a request is a navigation
    expect(src).not.toMatch(/sec-fetch-mode|navigate:/);
  });
});

describe("desktop bundle headers", () => {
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
    const src = readFileSync(join(import.meta.dirname, "..", "..", "server", "src", "cspweb.ts"), "utf8");
    // the checkout may have CRLF line ends; the server adds where violations are reported
    // (report-uri / report-to, #1266), which the app does not send: compare the rules themselves
    // the server builds it with cspWeb(turnstileOrigin, worldId) (MASVS-PLATFORM-2): without a Turnstile origin frame-src is 'self';
    // with World ID, connect-src names World's bridge (#2473)
    const text = src.replace(/\r\n/g, "\n");
    const m = text.match(/const cspWeb = \(turnstileOrigin: string, worldId: boolean\): string =>\s*([\s\S]*?);\n/)[1];
    const bridge = text.match(/export const WORLDID_BRIDGE = "(https:\/\/[a-z0-9.-]+)";/)[1];
    expect(WORLDID_BRIDGE).toBe(bridge);
    const rules = (csp) => csp.split(";").map((x) => x.trim()).filter((x) => x && !/^report-(uri|to)\b/.test(x));
    const server = (worldId) =>
      [...m.matchAll(/"([^"]*)"|`((?:[^`$]|\$\{(?:[^{}`]|`[^`]*`)*\})*)`/g)]
        .map((x) => x[1] ?? x[2].replace("${turnstileOrigin || \"'self'\"}", "'self'").replace('${worldId ? ` ${WORLDID_BRIDGE}` : ""}', worldId ? ` ${bridge}` : ""))
        .join("");
    expect(server(false)).not.toContain("${");
    expect(rules(HEADERS["content-security-policy"])).toEqual(rules(server(false)));
    expect(rules(cspWeb("", true))).toEqual(rules(server(true)));
    expect(cspWeb("", true)).toContain(`connect-src 'self' https://api.pwnedpasswords.com ${bridge};`);
  });
});

describe("desktop CSP connect-src (#2473)", () => {
  const connectSrc = (csp) => csp.split(";").map((x) => x.trim()).find((x) => x.startsWith("connect-src "));
  it("names World's bridge when the server has World ID (worldid.txt written at build time)", () => {
    const d = bundleDir(files);
    writeFileSync(join(d, "worldid.txt"), "1\n");
    const b = loadBundle(d);
    expect(b.worldId).toBe(true);
    expect(connectSrc(respond(b, "index.html", "GET").headers.get("content-security-policy"))).toBe(`connect-src 'self' https://api.pwnedpasswords.com ${WORLDID_BRIDGE}`);
    expect(connectSrc(notFound(b).headers.get("content-security-policy"))).toBe(`connect-src 'self' https://api.pwnedpasswords.com ${WORLDID_BRIDGE}`);
  });
  it("stays closed without it, and the file cannot name another place", () => {
    for (const body of [null, "\n", "0\n", "https://evil.example\n", "1 https://evil.example\n"]) {
      const d = bundleDir(files);
      if (body !== null) writeFileSync(join(d, "worldid.txt"), body);
      const b = loadBundle(d);
      expect(b.worldId).toBe(false);
      expect(connectSrc(respond(b, "index.html", "GET").headers.get("content-security-policy"))).toBe("connect-src 'self' https://api.pwnedpasswords.com");
    }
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
