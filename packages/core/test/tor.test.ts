// v0.40 `cap --tor`: requests go only through the SOCKS5 port, the name is
// resolved by the proxy (socks5h), and a missing Tor stops the request.
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CapClient, checkServerUrl, isOnionUrl } from "../src/index.ts";
import { DEFAULT_TOR_SOCKS, TorConnectError, TorUnavailable, parseSocks, torFetch, torSettings } from "../src/tor.ts";
import { deadPort, type DummySocks, startDummySocks } from "./dummy-socks.ts";

const ONION = "caplog" + "a".repeat(50) + ".onion"; // 56 letters of base32
const seen: { method: string; url: string; host: string; body: string }[] = [];
let web: Server;
let webPort = 0;
let socks: DummySocks;

beforeAll(async () => {
  web = createServer((req: IncomingMessage, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      seen.push({ method: req.method!, url: req.url!, host: req.headers.host!, body });
      if (req.url === "/api/prelogin") {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "no such account" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "set-cookie": ["a=1", "b=2"] });
      res.end(JSON.stringify({ ok: true, echo: body }));
    });
  });
  await new Promise<void>((r) => web.listen(0, "127.0.0.1", r));
  webPort = (web.address() as AddressInfo).port;
  // the "Tor": only the onion name is known, everything else is "not found"
  socks = await startDummySocks((ask) => (ask.host === ONION ? { host: "127.0.0.1", port: webPort } : null));
});

afterAll(async () => {
  await socks.close();
  await new Promise<void>((r) => web.close(() => r()));
});

describe("onion server URLs", () => {
  it("accepts http only for a v3 .onion (and localhost), as before for everything else", () => {
    expect(checkServerUrl(`http://${ONION}/`)).toBe(`http://${ONION}`);
    expect(checkServerUrl(`https://${ONION}`)).toBe(`https://${ONION}`);
    expect(isOnionUrl(`http://${ONION}`)).toBe(true);
    expect(isOnionUrl("https://vault.example.com")).toBe(false);
    expect(() => checkServerUrl("http://vault.example.com")).toThrow(/insecure/);
    expect(() => checkServerUrl("http://short.onion")).toThrow(/insecure/); // not a v3 name
    expect(() => checkServerUrl(`http://${ONION}.example.com`)).toThrow(/insecure/);
    expect(() => checkServerUrl(`http://${"1".repeat(56)}.onion`)).toThrow(/insecure/); // 1 is not base32
    // a name under the onion (the hosted vault is vault.<onion>, the site the onion itself)
    expect(checkServerUrl(`http://vault.${ONION}`)).toBe(`http://vault.${ONION}`);
    expect(isOnionUrl(`http://vault.${ONION}/`)).toBe(true);
    expect(() => checkServerUrl("http://vault.short.onion")).toThrow(/insecure/);
    expect(() => checkServerUrl(`http://-x.${ONION}`)).toThrow(/insecure/);
  });
});

describe("torSettings", () => {
  it("turns on with --tor, CAP_TOR=1 or a .onion server, and reads CAP_TOR_SOCKS", () => {
    expect(torSettings(false, "https://vault.example.com", {})).toBeNull();
    expect(torSettings(false, "https://vault.example.com", { CAP_TOR: "0" })).toBeNull();
    expect(torSettings(true, "https://vault.example.com", {})).toEqual({ socks: DEFAULT_TOR_SOCKS });
    expect(torSettings(false, "https://vault.example.com", { CAP_TOR: "1" })).toEqual({ socks: "127.0.0.1:9050" });
    expect(torSettings(false, `http://${ONION}`, {})).toEqual({ socks: "127.0.0.1:9050" });
    expect(torSettings(true, null, { CAP_TOR_SOCKS: "127.0.0.1:9150" })).toEqual({ socks: "127.0.0.1:9150" });
    expect(() => torSettings(true, null, { CAP_TOR_SOCKS: "9150" })).toThrow(/host:port/);
    expect(parseSocks("[::1]:9050")).toEqual({ host: "::1", port: 9050 });
  });
});

describe("torFetch", () => {
  it("goes through the SOCKS5 port and lets the proxy resolve the name (socks5h)", async () => {
    const before = socks.asks.length;
    const f = torFetch({ socks: socks.address });
    const r = await f(`http://${ONION}/api/thing?x=1`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ hi: "there" }) });
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({ ok: true, echo: '{"hi":"there"}' });
    expect(r.headers.get("set-cookie")).toContain("a=1");
    expect(socks.asks.slice(before)).toEqual([{ atyp: 3, host: ONION, port: 80 }]); // the name, never an address
    expect(seen.at(-1)).toMatchObject({ method: "POST", url: "/api/thing?x=1", host: ONION });
  });

  it("carries a whole CapClient (status and error body included)", async () => {
    const c = new CapClient(`http://${ONION}`);
    c.fetch = torFetch({ socks: socks.address });
    await expect(c.prelogin("nobody@example.test")).rejects.toMatchObject({ status: 404, message: "404 no such account" });
    expect(seen.at(-1)).toMatchObject({ method: "POST", url: "/api/prelogin", host: ONION });
    expect(JSON.parse(seen.at(-1)!.body)).toEqual({ email: "nobody@example.test" });
  });

  it("reports what Tor said when it cannot reach the server", async () => {
    const f = torFetch({ socks: socks.address });
    const other = "b".repeat(56) + ".onion";
    const err = await f(`http://${other}/`).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TorConnectError);
    expect(String((err as Error).message)).toMatch(/onion service not found/);
  });

  it("stops when Tor is not running and never connects directly", async () => {
    const count = seen.length;
    const f = torFetch({ socks: await deadPort() });
    const err = await f(`http://127.0.0.1:${webPort}/direct`).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TorUnavailable);
    expect((err as Error).message).toMatch(/cannot reach Tor at 127\.0\.0\.1:\d+ .*Nothing was sent outside Tor/);
    expect(seen.length).toBe(count); // the server (reachable directly) saw nothing
    const c = new CapClient(`http://${ONION}`);
    c.fetch = f;
    await expect(c.prelogin("x@example.test")).rejects.toBeInstanceOf(TorUnavailable);
  });

  it("speaks TLS through the tunnel for https servers", async () => {
    // the dummy Tor forwards to a plain http server, so the TLS handshake must fail:
    // what matters is that https is not downgraded to clear text
    const tlsSocks = await startDummySocks(() => ({ host: "127.0.0.1", port: webPort }));
    try {
      const err = await torFetch({ socks: tlsSocks.address })("https://vault.example.com/api").catch((e: unknown) => e);
      expect(err).toBeInstanceOf(Error);
      expect(tlsSocks.asks).toEqual([{ atyp: 3, host: "vault.example.com", port: 443 }]);
      expect(seen.some((s) => s.url === "/api")).toBe(false);
    } finally {
      await tlsSocks.close();
    }
  });
});
