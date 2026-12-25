// v0.27: alias mail relayed through Email Sending, and the destination check, against the real Worker.
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { readFileSync } from "node:fs";
import { join } from "node:path";
// the CSP report address of this build (empty in an edition that reports nowhere)
const CSP_REPORT = /const CSP_REPORT = "([^"]*)"/.exec(readFileSync(join(__dirname, "../src/index.ts"), "utf8"))![1]!;
const expectReport = (csp: string | null) => (CSP_REPORT ? expect(csp).toContain(`report-uri ${CSP_REPORT}`) : expect(csp).not.toContain("report-uri"));

spreadIps();

const relayUrl = inject("relayUrl");
const fakeCfUrl = inject("fakeCfUrl");
const DOMAIN = "relay.example.com";
const CF = "mx.cloudflare.net";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("relayPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

async function signedIn(): Promise<CapClient> {
  const email = `relay-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;
  const pw = "a long enough master password for tests";
  const c = new CapClient(relayUrl);
  await c.register(email, pw);
  await c.login(email, pw);
  return c;
}

type Call = { method: string; path: string; body: { from: string; to: string; subject?: string; text?: string; raw?: string } };
const relayCalls = async (to: string): Promise<Call[]> =>
  ((await (await fetch(`${fakeCfUrl}/__calls`)).json()) as Call[]).filter((x) => x.path.startsWith("/relay/") && x.body?.to === to);

/** The token of the last link mailed to `to`. */
async function lastToken(to: string): Promise<string> {
  const plain = (await relayCalls(to)).filter((x) => x.path === "/relay/plain");
  const m = /verify-destination\?t=([A-Za-z0-9_-]+)/.exec(plain.at(-1)!.body.text!);
  return m![1]!;
}

async function deliver(to: string, from: string) {
  const raw = [
    "Received: from mx.example.net",
    "DKIM-Signature: v=1; d=example.com; b=abc",
    `From: ${from}`,
    `To: ${to}`,
    `Authentication-Results: ${CF}; dkim=pass header.d=example.com; spf=pass smtp.mailfrom=b@example.com; dmarc=pass header.from=example.com`,
    "Subject: hello",
    `Message-ID: <${Math.random().toString(36).slice(2)}@example.net>`,
    "Content-Type: text/plain",
    "",
    "hi there",
    "",
  ].join("\r\n");
  const envFrom = /<([^>]+)>/.exec(from)?.[1] ?? from;
  return fetch(`${relayUrl}/cdn-cgi/handler/email?from=${encodeURIComponent(envFrom)}&to=${encodeURIComponent(to)}`, { method: "POST", body: raw });
}

const lastAction = (aliasId: string) =>
  sql<{ action: string }>(`SELECT action FROM alias_message WHERE alias_id = '${aliasId}' ORDER BY at DESC, rowid DESC LIMIT 1`)[0]?.action;

const statusOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
};

describe("relay", () => {
  it("delivers only after the destination is confirmed, with a rewritten From", async () => {
    const c = await signedIn();
    const s0 = await c.aliasSettings();
    expect(s0).toMatchObject({ enabled: true, domain: DOMAIN, destination: null, relay: true, destination_verified: false });

    const dest = `me-${Date.now()}@example.org`;
    expect(await c.setAliasDestination(dest)).toEqual({ link: "sent" });
    const s1 = await c.aliasSettings();
    expect(s1.destination_verified).toBe(false);
    expect(typeof s1.link_sent_at).toBe("number");

    const al = await c.createAlias("https://www.example.com/");
    // not confirmed: refused, nothing relayed
    await deliver(al.address, "Shop <news@example.com>");
    expect(lastAction(al.id)).toBe("rejected");
    expect((await relayCalls(dest)).filter((x) => x.path === "/relay/raw")).toHaveLength(0);

    // the link mail
    const plain = (await relayCalls(dest)).filter((x) => x.path === "/relay/plain");
    expect(plain).toHaveLength(1);
    expect(plain[0]!.body.from).toBe("relay@mail.example.test");
    const token = await lastToken(dest);

    // GET only shows a button (a mail scanner opening the link confirms nothing)
    const page = await fetch(`${relayUrl}/verify-destination?t=${token}`);
    expect(page.headers.get("referrer-policy")).toBe("same-origin"); // #3365
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toContain("form-action 'self'");
    expect(page.headers.get("content-security-policy")).not.toContain("script-src");
    expectReport(page.headers.get("content-security-policy"));
    expect(await page.text()).toContain('method="post"');
    expect((await c.aliasSettings()).destination_verified).toBe(false);

    // pressing the button confirms; the link then is used up
    const post = () => fetch(`${relayUrl}/verify-destination`, { method: "POST", body: new URLSearchParams({ t: token }) });
    expect((await post()).status).toBe(200);
    expect((await c.aliasSettings()).destination_verified).toBe(true);
    expect((await post()).status).toBe(404);
    expect((await fetch(`${relayUrl}/verify-destination?t=${token}`)).status).toBe(404);

    // now relayed: From is ours, the sender is in the name and Reply-To, signatures are gone
    await deliver(al.address, "Shop <news@example.com>");
    expect(lastAction(al.id)).toBe("forwarded");
    const raw = (await relayCalls(dest)).filter((x) => x.path === "/relay/raw");
    expect(raw).toHaveLength(1);
    expect(raw[0]!.body.from).toBe("relay@mail.example.test");
    const head = raw[0]!.body.raw!.split("\r\n\r\n")[0]!;
    expect(head).toMatch(/^From: =\?UTF-8\?B\?.+<relay@mail\.example\.test>/m);
    expect(head).toContain("Reply-To: Shop <news@example.com>");
    expect(head).toContain("X-CAP-Sender-Auth: verified");
    expect(head).not.toMatch(/DKIM-Signature|Received:|Authentication-Results/);
    expect(raw[0]!.body.raw!.endsWith("\r\n\r\nhi there\r\n")).toBe(true);

    // a second address: changing it drops the proof
    const dest2 = `other-${Date.now()}@example.org`;
    expect(await c.setAliasDestination(dest2)).toEqual({ link: "sent" });
    expect((await c.aliasSettings()).destination_verified).toBe(false);
    // the old link (for the first address) no longer works either
    expect((await post()).status).toBe(404);
    await deliver(al.address, "Shop <news@example.com>");
    expect(lastAction(al.id)).toBe("rejected");
    expect((await relayCalls(dest2)).filter((x) => x.path === "/relay/raw")).toHaveLength(0);

    // resend waits a minute
    expect(await statusOf(c.resendAliasLink())).toBe(429);
  });

  it("a destination Email Sending refuses is recorded as failed, not lost silently", async () => {
    const c = await signedIn();
    const dest = `bounce-${Date.now()}@example.org`;
    expect(await c.setAliasDestination(dest)).toEqual({ link: "failed" });
    // force-confirm (the link could not be mailed) to reach the delivery path
    sql(`UPDATE account SET alias_destination_verified_at = 1 WHERE alias_destination = '${dest}'`);
    const al = await c.createAlias("https://shop.example.net/");
    const r = await deliver(al.address, "Shop <news@example.com>");
    expect(r.status).toBeLessThan(600);
    expect(lastAction(al.id)).toBe("failed");
  });

  it("the verify page is off without a relay, and rejects junk tokens", async () => {
    expect((await fetch(`${inject("baseUrl")}/verify-destination?t=abc`)).status).toBe(404);
    expect((await fetch(`${relayUrl}/verify-destination?t=${"x".repeat(80)}`)).status).toBe(404);
    expect((await fetch(`${relayUrl}/verify-destination?t=%3Cscript%3E`)).status).toBe(404);
    const r = await fetch(`${relayUrl}/verify-destination`, { method: "POST", body: new URLSearchParams({ t: "nope" }) });
    expect(r.status).toBe(404);
  });
});
