// ASVS V7.1.2 (#1475): one account has at most POLICY.maxSessions sessions at once. A new sign-in past it
// ends the session used least recently; the others and the new one keep working.
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient } from "@cap/core";
import { POLICY } from "../src/config.ts";
import { spreadIps } from "./ip.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "session limit test master password, long enough";

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

describe("concurrent sessions", () => {
  it(`past ${POLICY.maxSessions} sessions the least recently used one ends`, async () => {
    const email = `seslimit-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
    await new CapClient(baseUrl).register(email, pw);
    const clients: CapClient[] = [];
    for (let i = 0; i < POLICY.maxSessions; i++) {
      const c = new CapClient(baseUrl);
      await c.login(email, pw);
      clients.push(c);
    }
    expect((await clients.at(-1)!.listSessions()).sessions).toHaveLength(POLICY.maxSessions);
    const next = new CapClient(baseUrl);
    await next.login(email, pw);
    const list = (await next.listSessions()).sessions;
    expect(list).toHaveLength(POLICY.maxSessions);
    // the oldest sign-in is gone, every later one and the new one still work
    expect(await status(clients[0]!.listSessions())).toBe(401);
    expect(await status(clients[1]!.listSessions())).toBe(0);
    expect(await status(clients.at(-1)!.listSessions())).toBe(0);
    expect(list.filter((s) => s.current)).toHaveLength(1);
  });
});
