// Per-alias Email Routing rules (routing.ts) and their config, without a Worker.
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import { addAliasRoute } from "../src/routing.ts";

const RC = { zoneId: "z1", worker: "cap-worker", token: "t0k" };
const PEPPER = "p".repeat(32);

function fakeFetch(status: number, body: unknown) {
  const calls: { url: string; init: RequestInit }[] = [];
  const fn = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  return { fn, calls };
}

describe("addAliasRoute", () => {
  it("posts a literal-to-Worker rule and returns its id", async () => {
    const f = fakeFetch(200, { success: true, result: { id: "rule1" } });
    expect(await addAliasRoute(RC, "abc@a.example.com", f.fn)).toBe("rule1");
    expect(f.calls[0]!.url).toBe("https://api.cloudflare.com/client/v4/zones/z1/email/routing/rules");
    expect((f.calls[0]!.init.headers as Record<string, string>).authorization).toBe("Bearer t0k");
    const sent = JSON.parse(String(f.calls[0]!.init.body));
    expect(sent.matchers).toEqual([{ type: "literal", field: "to", value: "abc@a.example.com" }]);
    expect(sent.actions).toEqual([{ type: "worker", value: ["cap-worker"] }]);
    expect(sent.enabled).toBe(true);
  });

  it("throws with the API's message on failure", async () => {
    const f = fakeFetch(400, { success: false, errors: [{ message: "rules limit reached" }] });
    await expect(addAliasRoute(RC, "abc@a.example.com", f.fn)).rejects.toThrow(/400 rules limit reached/);
  });

  it("throws when the response has no id", async () => {
    const f = fakeFetch(200, { success: true, result: {} });
    await expect(addAliasRoute(RC, "abc@a.example.com", f.fn)).rejects.toThrow();
  });
});

describe("ALIAS_ROUTE_* config", () => {
  const base = { DB: {} as D1Database, PEPPER, ALIAS_DOMAIN: "a.example.com" };

  it("is off when none are set", () => {
    expect(loadConfig(base).aliasRouting).toBeNull();
  });

  it("is on when all three are set", () => {
    const cfg = loadConfig({ ...base, ALIAS_ROUTE_ZONE_ID: "z", ALIAS_ROUTE_WORKER: "w", ALIAS_ROUTE_TOKEN: "t" });
    expect(cfg.aliasRouting).toEqual({ zoneId: "z", worker: "w", token: "t" });
  });

  it("fails closed when only some are set", () => {
    expect(() => loadConfig({ ...base, ALIAS_ROUTE_ZONE_ID: "z", ALIAS_ROUTE_WORKER: "w" })).toThrow(ConfigError);
  });
});
