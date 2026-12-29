// RELAY_OPENS_AT (src/config.ts): no new relayed alias before the start of the service.
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig, relayNotOpen } from "../src/config.ts";

const env = { DB: {} as D1Database, PEPPER: "p".repeat(64), ALIAS_DOMAIN: "one.test" };
const OPEN = "2027-01-01T00:00:00+09:00";

describe("RELAY_OPENS_AT", () => {
  it("refuses until the moment and opens by itself", () => {
    const cfg = loadConfig({ ...env, RELAY_OPENS_AT: OPEN });
    const t = Date.UTC(2026, 11, 31, 15);
    expect(cfg.relayOpensAt).toBe(t);
    expect(relayNotOpen(cfg, t - 1)).toBe("Forwarding aliases open on January 1, 2027 (Japan time).");
    expect(relayNotOpen(cfg, t)).toBeNull();
  });
  it("unset = open", () => expect(relayNotOpen(loadConfig(env), 0)).toBeNull());
  it("a value without an offset, or no date, is a config error", () => {
    for (const v of ["2027-01-01T00:00:00", "2027-01-01", "soon", "2027-13-01T00:00:00Z"]) expect(() => loadConfig({ ...env, RELAY_OPENS_AT: v })).toThrow(ConfigError);
  });
});
