// v0.40: the local MCP reaches the server only through Tor when asked
// (session.fetch = torFetch), against the real Worker (wrangler dev + local D1).
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import { CapClient, type ItemBody, newId } from "@cap/core";
import { torFetch } from "@cap/core/tor";
import { deadPort, type DummySocks, startDummySocks } from "../../../packages/core/test/dummy-socks.ts";
import { Vault } from "../src/vault.ts";

declare module "vitest" {
  export interface ProvidedContext {
    baseUrl: string;
  }
}

const baseUrl = inject("baseUrl");
const email = `mcp-tor-${Date.now()}@example.test`;
const master = "a long master password for the tor test";
let token = "";
let socks: DummySocks;

beforeAll(async () => {
  const c = new CapClient(baseUrl);
  await c.register(email, master);
  await c.login(email, master);
  await c.putItem(newId(), 0, { title: "Over Tor", username: "onion", password: "pw-over-tor-1" } satisfies ItemBody);
  token = c.token!;
  c.lock();
  const u = new URL(baseUrl);
  socks = await startDummySocks(() => ({ host: u.hostname, port: Number(u.port) }));
});

afterAll(async () => {
  await socks.close();
});

describe("local MCP over Tor", () => {
  it("unlocks and syncs through the SOCKS port, the name resolved by Tor", async () => {
    const u = new URL(baseUrl);
    const v = new Vault({ server: baseUrl, email, token, fetch: torFetch({ socks: socks.address }) }, () => Date.now(), 60_000);
    expect(await v.tryUnlock(master)).toBeNull();
    const items = await v.visible();
    expect(items.map((i) => i.body!.title)).toContain("Over Tor");
    expect(socks.asks.length).toBeGreaterThanOrEqual(2);
    for (const a of socks.asks) expect(a).toEqual({ atyp: 3, host: u.hostname, port: Number(u.port) });
    v.lock();
  });

  it("says Tor is missing instead of connecting directly", async () => {
    const before = socks.asks.length;
    const v = new Vault({ server: baseUrl, email, token, fetch: torFetch({ socks: await deadPort() }) }, () => Date.now(), 60_000);
    expect(await v.tryUnlock(master)).toMatch(/Could not reach Tor/);
    expect(v.unlocked).toBe(false);
    expect(socks.asks.length).toBe(before);
  });
});
