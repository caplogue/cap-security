// #2473: the web vault's Content-Security-Policy must let the browser reach every place IDKit talks to,
// or "Turn on World ID" ends in "Cannot reach the server" and no QR code (the browser stops the request).
// - the installed IDKit (the build the browser gets) names World's bridge and nothing else to call:
//   a new version that calls another place, or calls in another way, fails here before it ships
// - the policy names the bridge only on a server with World ID, and nothing else changes with it
// - the real Worker (World ID set up in setup.ts) sends that policy with the vault, and says so in /api/health
// - the apps' copies of the policy (desktop, Android, iOS) name the same bridge
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, inject, it } from "vitest";
import { worldIdConfigured, type Env } from "../src/config.ts";
import { WORLDID_BRIDGE, cspWeb } from "../src/cspweb.ts";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..", "..");
const require = createRequire(import.meta.url);
// package.json "module" / exports "import": what esbuild puts into the web vault's app.js
const idkitDir = dirname(require.resolve("@worldcoin/idkit-core"));
const idkit = readFileSync(join(idkitDir, "index.js"), "utf8");
const runtime = readFileSync(join(idkitDir, "runtime.cjs"), "utf8");

const connectSrc = (csp: string) => (/(?:^|; )connect-src ([^;]*)/.exec(csp)?.[1] ?? "").split(" ");
const BASE =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self' https://api.pwnedpasswords.com; manifest-src 'self'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; " +
  "require-trusted-types-for 'script'";

describe("what IDKit reaches from the browser", () => {
  it("every URL in IDKit is known: the bridge it calls, the links a person opens, a comment", () => {
    const urls = [...new Set(idkit.match(/https?:\/\/[A-Za-z0-9._~:/?#@!$&*+,;=%-]+/g) ?? [])].sort();
    const known: Record<string, "fetch" | "link" | "comment"> = {
      "https://bridge.worldcoin.org": "fetch",
      "https://world.org/verify": "link", // connectorURI: the QR code and the "Open World App" link
      "https://staging.world.org/verify": "link",
      "https://sandbox.world.org/verify": "link",
      "https://mathiasbynens.be/notes/javascript-encoding": "comment",
    };
    // a URL not listed here: read how IDKit uses it, then add it here and (if the browser calls it) to cspweb.ts
    expect(urls.filter((u) => !(u in known))).toEqual([]);
    const fetched = urls.filter((u) => known[u] === "fetch").map((u) => new URL(u).origin);
    expect(fetched).toEqual([WORLDID_BRIDGE]);
    for (const o of fetched) expect(connectSrc(cspWeb("", true))).toContain(o);
  });

  it("IDKit calls out only through fetchBridge, and only to the bridge", () => {
    // the one fetch is runtime.cjs fetchBridge (globalThis.fetch); index.js has no other way out
    expect(runtime).toMatch(/function fetchBridge\(input, init\) \{\s*const fetch = options\.fetch \?\? globalThis\.fetch;/);
    for (const other of [/\bWebSocket\b/, /\bEventSource\b/, /\bXMLHttpRequest\b/, /\bsendBeacon\b/, /\bWebAssembly\b/, /\bimportScripts\b/, /\bnew Worker\b/, /(?<![\w.])fetch\(/, /(?<![\w$])import\(/]) {
      expect(idkit, String(other)).not.toMatch(other);
      expect(runtime.replace("return fetch(input, init);", ""), String(other)).not.toMatch(other);
    }
    const calls = idkit.match(/fetchBridge\(\s*endpoint\(\s*(?:this\.)?config\.bridge_url \?\? DEFAULT_BRIDGE,/g) ?? [];
    expect(calls.length).toBeGreaterThan(0);
    // every call goes to the bridge (the import line is the only other mention)
    expect((idkit.match(/fetchBridge\(/g) ?? []).length).toBe(calls.length);
    expect(idkit).toContain(`var DEFAULT_BRIDGE = "${WORLDID_BRIDGE}";`);
    // the vault never names another bridge: the policy would stop it
    expect(readFileSync(join(repo, "apps", "web", "src", "ui", "worldid.ts"), "utf8")).not.toMatch(/bridge_url|override_connect_base_url/);
  });
});

describe("the web vault's policy", () => {
  it("names the bridge only with World ID, and changes nothing else", () => {
    expect(cspWeb("", false)).toBe(BASE);
    expect(cspWeb("", true)).toBe(BASE.replace("https://api.pwnedpasswords.com;", `https://api.pwnedpasswords.com ${WORLDID_BRIDGE};`));
    expect(connectSrc(cspWeb("", false))).toEqual(["'self'", "https://api.pwnedpasswords.com"]);
    expect(connectSrc(cspWeb("https://check.example.com", true))).toEqual(["'self'", "https://api.pwnedpasswords.com", WORLDID_BRIDGE]);
    expect(cspWeb("https://check.example.com", true)).toContain("frame-src https://check.example.com;");
    expect(WORLDID_BRIDGE).toMatch(/^https:\/\/[a-z0-9.-]+$/); // one origin: no wildcard, no path
  });

  it("World ID counts as set up only with all three settings in shape", () => {
    const ok = { WORLDID_APP_ID: "app_test_cap0001", WORLDID_RP_ID: "rp_0123456789abcdef", WORLDID_SIGNING_KEY: "ab".repeat(32) };
    expect(worldIdConfigured(ok as unknown as Env)).toBe(true);
    expect(worldIdConfigured({} as Env)).toBe(false);
    expect(worldIdConfigured({ ...ok, WORLDID_SIGNING_KEY: "" } as unknown as Env)).toBe(false);
    expect(worldIdConfigured({ ...ok, WORLDID_SIGNING_KEY: "short" } as unknown as Env)).toBe(false);
    expect(worldIdConfigured({ ...ok, WORLDID_APP_ID: "nope" } as unknown as Env)).toBe(false);
  });

  it("the Worker with World ID sends it with the vault, not with the API", async () => {
    const baseUrl = inject("baseUrl");
    const page = await fetch(`${baseUrl}/`);
    const csp = page.headers.get("content-security-policy") ?? "";
    expect(connectSrc(csp)).toEqual(["'self'", "https://api.pwnedpasswords.com", WORLDID_BRIDGE]);
    expect(csp.startsWith(cspWeb("", true).split("frame-src")[0]!)).toBe(true);
    const health = await fetch(`${baseUrl}/api/health`);
    expect(health.headers.get("content-security-policy")).not.toContain("connect-src");
    expect(await health.json()).toMatchObject({ worldid: true });
  });
});

describe("the apps' copies of the policy", () => {
  const read = (...p: string[]) => readFileSync(join(repo, ...p), "utf8");
  it("desktop, Android and iOS name the same bridge, only for a server with World ID", () => {
    const desktop = read("apps", "desktop", "src", "serve.mjs");
    expect(desktop).toContain(`export const WORLDID_BRIDGE = "${WORLDID_BRIDGE}";`);
    expect(desktop).toContain("connect-src 'self' https://api.pwnedpasswords.com${worldId ? ` ${WORLDID_BRIDGE}` : \"\"};");
    const android = read("apps", "android", "app", "src", "main", "java", "com", "caplogue", "capsecurity", "Bundle.java");
    expect(android).toContain(`public static final String WORLDID_BRIDGE = "${WORLDID_BRIDGE}";`);
    expect(android).toContain(`"connect-src 'self' https://api.pwnedpasswords.com" + (worldId ? " " + WORLDID_BRIDGE : "")`);
    const ios = read("apps", "ios", "scripts", "copy-web.mjs");
    expect(ios).toContain(`const WORLDID_BRIDGE = "${WORLDID_BRIDGE}";`);
    expect(ios).toContain("`connect-src 'self' https://api.pwnedpasswords.com${worldId ? ` ${WORLDID_BRIDGE}` : \"\"}`");
  });
});

// #5405: the "it was me" button (src/cloud/pmlink.ts) did nothing in a browser: the page is under /api/, whose policy
// has form-action 'none'. The Worker's own response is what counts here (the routes alone carry no policy).
describe("the pmlink notice page may post its own form", () => {
  it("form-action 'self' on the notice page only; the API keeps 'none'", async () => {
    const csp = async (path: string) => (await fetch(`${inject("baseUrl")}${path}`)).headers.get("content-security-policy") ?? "";
    const page = await csp("/api/pmlink/notice/1/x");
    expect(page).toContain("form-action 'self'");
    expect(page).toContain("default-src 'none'");
    expect(page).toContain("frame-ancestors 'none'");
    for (const p of ["/api/health", "/api/pmlink/other"]) expect(await csp(p)).toContain("form-action 'none'");
  });
});
