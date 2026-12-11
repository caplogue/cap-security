// Audit T-27: an /api/ (or /mcp) request with no cf-connecting-ip that did not come through the onion relay
// is refused with 400, instead of being counted with every other such request as the one address "unknown".
// wrangler dev always adds cf-connecting-ip, so this calls the Worker's fetch in-process.
import { timingSafeEqual } from "node:crypto";
import { describe, expect, it } from "vitest";
import worker from "../src/index.ts";
import { CAP_VERSION } from "../src/version.ts";
import { MCP_SERVER_VERSION } from "../src/mcp.ts";

// crypto.subtle.timingSafeEqual is a Workers API (the relay check uses it); Node has it in node:crypto.
const subtle = crypto.subtle as SubtleCrypto & { timingSafeEqual?: (a: ArrayBufferView, b: ArrayBufferView) => boolean };
subtle.timingSafeEqual ??= (a, b) => timingSafeEqual(a, b);

const relayKey = "r".repeat(40);
const call = (path: string, headers: Record<string, string> = {}, init: RequestInit = {}) =>
  worker.fetch(new Request(`https://vault.example.test${path}`, { ...init, headers }), { ONION_RELAY_KEY: relayKey } as never, {
    waitUntil() {},
    passThroughOnException() {},
  } as never);

describe("requests without a client address", () => {
  it("cf-connecting-ip なしの /api/ は 400", async () => {
    const r = await call("/api/health");
    expect(r.status).toBe(400);
    expect(await r.json()).toEqual({ error: "missing client address" });
    expect((await call("/api/prelogin", {}, { method: "POST", body: "{}" })).status).toBe(400);
    expect((await call("/mcp", {}, { method: "POST", body: "{}" })).status).toBe(400);
    // an empty header is no address either
    expect((await call("/api/health", { "cf-connecting-ip": " " })).status).toBe(400);
    // a wrong relay key is not the relay
    expect((await call("/api/health", { "x-cap-relay": "x".repeat(40) })).status).toBe(400);
  });

  it("with an address, or through the relay, the request goes on", async () => {
    // (no PEPPER in this env, so past the check the config fails: 500, not 400)
    expect((await call("/api/health", { "cf-connecting-ip": "10.1.2.3" })).status).not.toBe(400);
    expect((await call("/api/health", { "x-cap-relay": relayKey })).status).not.toBe(400);
  });

  it("the pages are not affected", async () => {
    expect((await call("/.well-known/security.txt")).status).not.toBe(400);
  });
});

describe("version", () => {
  it("health and MCP report the one released version", () => {
    expect(CAP_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
    expect(MCP_SERVER_VERSION).toBe(CAP_VERSION);
  });
});
