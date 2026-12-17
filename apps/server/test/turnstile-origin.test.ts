// MASVS-PLATFORM-2 (#1516): with TURNSTILE_ORIGIN the Turnstile check (Cloudflare's script) is served on
// its own origin, never on the vault's: the vault frames it cross-origin and takes its message from there.
import { describe, expect, it } from "vitest";
import worker from "../src/index.ts";
import { loadConfig } from "../src/config.ts";

const VAULT = "https://vault.example.test";
const CHECK = "https://check.example.test";
const env = {
  PEPPER: "ab".repeat(32),
  SIGNUP: "open",
  PUBLIC_ORIGIN: VAULT,
  TURNSTILE_SITE_KEY: "1x00000000000000000000AA",
  TURNSTILE_SECRET: "ts-secret",
  TURNSTILE_ORIGIN: CHECK,
};
const call = (url: string, e: Record<string, string> = env) =>
  worker.fetch(new Request(url, { headers: { "cf-connecting-ip": "10.1.2.3" } }), e as never, {
    waitUntil() {},
    passThroughOnException() {},
  } as never);

describe("the Turnstile check on its own origin", () => {
  it("is served on the check's host, framed by the vault only, and posts to the vault only", async () => {
    const r = await call(`${CHECK}/turnstile`);
    expect(r.status).toBe(200);
    const csp = r.headers.get("content-security-policy")!;
    expect(csp).toContain(`frame-ancestors ${VAULT};`);
    expect(r.headers.get("x-frame-options")).toBeNull();
    expect(r.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    const html = await r.text();
    expect(html).toContain(`parent.postMessage({capTurnstile:t},"${VAULT}")`);
    expect(html).not.toContain("location.origin");
    // the frame's height goes to the vault only, and the compact form only for a vault that follows it (?fit=1)
    expect(html).toContain(`parent.postMessage({capTurnstileHeight:Math.ceil(document.documentElement.scrollHeight)},"${VAULT}")`);
    expect(html).toContain("fit=1");
    expect((await call(`${CHECK}/turnstile?fit=1`)).status).toBe(200);
  });

  it("is not served on the vault's origin, and the check's host serves nothing else", async () => {
    expect((await call(`${VAULT}/turnstile`)).status).toBe(404);
    for (const p of ["/", "/index.html", "/verify-email?t=x", "/api/health", "/.well-known/security.txt"]) {
      expect((await call(`${CHECK}${p}`)).status, p).toBe(404);
    }
  });

  it("the vault's pages may frame only the check's origin; health names it", async () => {
    const r = await call(`${VAULT}/api/health`);
    expect(await r.json()).toMatchObject({ turnstile: true, turnstile_origin: CHECK });
    const csp = (await call(`${VAULT}/`)).headers.get("content-security-policy")!;
    expect(csp).toContain(`frame-src ${CHECK};`);
    expect(csp).not.toContain("frame-src 'self'");
  });

  it("the setting is checked", () => {
    expect(() => loadConfig({ ...env, TURNSTILE_ORIGIN: "https://check.example.test/" } as never)).toThrow(/TURNSTILE_ORIGIN/);
    expect(() => loadConfig({ ...env, TURNSTILE_ORIGIN: "http://check.example.test" } as never)).toThrow(/TURNSTILE_ORIGIN/);
    expect(() => loadConfig({ ...env, PUBLIC_ORIGIN: "" } as never)).toThrow(/PUBLIC_ORIGIN/);
    expect(() => loadConfig({ ...env, TURNSTILE_ORIGIN: VAULT } as never)).toThrow(/differ/);
    expect(loadConfig({ ...env, TURNSTILE_ORIGIN: "" } as never).turnstile?.origin).toBe("");
  });

  it("without TURNSTILE_ORIGIN the check stays on the vault's origin (self-hosting default)", async () => {
    const same = { ...env, TURNSTILE_ORIGIN: "" };
    const r = await call(`${VAULT}/turnstile`, same);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-security-policy")).toContain("frame-ancestors 'self'");
    expect(r.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(await r.text()).toContain("parent.postMessage({capTurnstile:t},location.origin)");
    expect((await call(`${VAULT}/`, same)).headers.get("content-security-policy")).toContain("frame-src 'self';");
  });
});
