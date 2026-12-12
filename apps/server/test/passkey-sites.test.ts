// #1671: the daily cron fetches the list of sites that accept passkeys, stores it only when it changed,
// keeps the stored list when the fetch fails, and GET /api/passkey-sites hands the whole list out.
import { describe, expect, inject, it } from "vitest";
import type { Call } from "./setup.ts";

const gateUrl = inject("gateUrl");
const fake = inject("fakeCfUrl");

const cron = () => fetch(`${gateUrl}/__scheduled?cron=0+18+*+*+*`);
const fetched = async () => ((await (await fetch(`${fake}/__calls`)).json()) as Call[]).filter((c) => c.path === "/passkeys/all.json").length;
const list = async () => (await (await fetch(`${gateUrl}/api/passkey-sites`)).json()) as { updated_at: number | null; sites: Record<string, { login: boolean; mfa: boolean; doc?: string }> };
const setVersion = (v: string) => fetch(`${fake}/passkeys/version`, { method: "POST", body: JSON.stringify({ v }) });

/** Runs the daily cron and waits until the fake upstream was asked and the work after it had time to finish. */
async function runCron() {
  const before = await fetched();
  expect((await cron()).ok).toBe(true);
  for (let i = 0; i < 100 && (await fetched()) === before; i++) await new Promise((r) => setTimeout(r, 100));
  await new Promise((r) => setTimeout(r, 1500));
}

describe("passkey site list (#1671)", () => {
  it("stores the list once a day, only the sites that accept passkeys; the same version is not written again; a failure keeps it", async () => {
    await setVersion("1");
    await runCron();
    const one = await list();
    expect(Object.keys(one.sites).sort()).toEqual(["accounts.example-games.jp", "example-shop.com"]); // the wish-list entry is not a supporter
    expect(one.sites["example-shop.com"]).toEqual({ login: true, mfa: false, doc: "https://example-shop.com/help/passkeys" });
    expect(one.updated_at).toBeGreaterThan(0);

    await runCron(); // same upstream content: nothing written
    expect((await list()).updated_at).toBe(one.updated_at);

    await setVersion("down"); // the upstream fails: the stored list stays
    await runCron();
    expect(await list()).toEqual(one);

    await setVersion("2");
    await runCron();
    const two = await list();
    expect(two.sites["new.example.org"]).toEqual({ login: true, mfa: true });
    expect(two.updated_at).toBeGreaterThan(one.updated_at!);
    await setVersion("1");
  });

  it("hands the whole list to anyone (no item URL is asked for), with an ETag (304 when unchanged)", async () => {
    const r = await fetch(`${gateUrl}/api/passkey-sites`);
    expect(r.status).toBe(200);
    const etag = r.headers.get("etag")!;
    expect(etag).toMatch(/^"[0-9a-f]{32}"$/);
    expect((await fetch(`${gateUrl}/api/passkey-sites`, { headers: { "if-none-match": etag } })).status).toBe(304);
  });
});
