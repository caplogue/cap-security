// ASVS V12.3.5 (#1487): with ONION_RELAY_CERT set, a request counts as the onion relay only when the TLS connection
// carried the relay's own client certificate (Cloudflare API Shield mTLS), not because of the header alone.
import { describe, expect, it } from "vitest";
import { relayCertOk, relayCertPins } from "../src/http.ts";
import { ConfigError, loadConfig } from "../src/config.ts";

const fp = "ab".repeat(32);
const good = { certPresented: "1", certVerified: "SUCCESS", certRevoked: "0", certFingerprintSHA256: fp };

describe("relay client certificate", () => {
  it("pins are read with colons, spaces and capitals", () => {
    expect(relayCertPins(` ${fp.toUpperCase().match(/../g)!.join(":")} , ${"cd".repeat(32)}`)).toEqual([fp, "cd".repeat(32)]);
    expect(relayCertPins(undefined)).toEqual([]);
  });

  it("only a verified, unrevoked certificate with a pinned fingerprint passes", () => {
    expect(relayCertOk(good, [fp])).toBe(true);
    expect(relayCertOk(good, ["cd".repeat(32), fp])).toBe(true);
    expect(relayCertOk(undefined, [fp])).toBe(false);
    expect(relayCertOk({}, [fp])).toBe(false);
    expect(relayCertOk({ ...good, certPresented: "0" }, [fp])).toBe(false);
    expect(relayCertOk({ ...good, certVerified: "FAILED:self signed certificate" }, [fp])).toBe(false);
    expect(relayCertOk({ ...good, certRevoked: "1" }, [fp])).toBe(false);
    // another certificate issued under the same zone CA
    expect(relayCertOk({ ...good, certFingerprintSHA256: "cd".repeat(32) }, [fp])).toBe(false);
    expect(relayCertOk(good, [])).toBe(false);
  });

  it("the config refuses a wrong fingerprint and a certificate without the key", () => {
    const pepper = "p".repeat(64);
    expect(() => loadConfig({ PEPPER: pepper, ONION_RELAY_KEY: "k".repeat(32), ONION_RELAY_CERT: fp } as never)).not.toThrow();
    expect(() => loadConfig({ PEPPER: pepper, ONION_RELAY_KEY: "k".repeat(32), ONION_RELAY_CERT: "abc" } as never)).toThrow(ConfigError);
    expect(() => loadConfig({ PEPPER: pepper, ONION_RELAY_CERT: fp } as never)).toThrow(ConfigError);
  });
});
