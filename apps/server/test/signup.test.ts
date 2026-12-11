// v0.28: open sign-up behind Turnstile, and the mailed link that proves the address.
import { CAP_VERSION } from "../src/version.ts";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient } from "@cap/core";

const gateUrl = inject("gateUrl");
const fakeCfUrl = inject("fakeCfUrl");
const PW = "a long enough master password for tests";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("gatePersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const statusOf = async (p: Promise<unknown>) => {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
};

const newEmail = () => `gate-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;

type Call = { path: string; body: { to?: string; text?: string } };
async function linkToken(to: string): Promise<string | null> {
  const calls = ((await (await fetch(`${fakeCfUrl}/__calls`)).json()) as Call[]).filter((x) => x.path === "/relay/plain" && x.body?.to === to);
  const m = /verify-email\?t=([A-Za-z0-9_-]+)/.exec(calls.at(-1)?.body.text ?? "");
  return m?.[1] ?? null;
}

describe("open sign-up, guarded", () => {
  it("health tells the page what to show; the check page is framed by this origin only", async () => {
    const h = (await (await fetch(`${gateUrl}/api/health`)).json()) as Record<string, unknown>;
    expect(h).toMatchObject({ signup: "open", turnstile: true, email_verify: true });
    const plain = (await (await fetch(`${inject("baseUrl")}/api/health`)).json()) as Record<string, unknown>;
    expect(plain).toMatchObject({ turnstile: false, email_verify: false });
    expect(plain.version).toBe(CAP_VERSION);

    const r = await fetch(`${gateUrl}/turnstile`);
    expect(r.status).toBe(200);
    const csp = r.headers.get("content-security-policy")!;
    expect(csp).toContain("frame-ancestors 'self'");
    expect(csp).toMatch(/script-src 'nonce-[A-Za-z0-9_-]+' https:\/\/challenges\.cloudflare\.com/);
    expect(r.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(r.headers.get("x-cap-nonce")).toBeNull();
    expect(await r.text()).toContain('data-sitekey="1x00000000000000000000AA"');
    expect((await fetch(`${inject("baseUrl")}/turnstile`)).status).toBe(404);
    // the vault page itself loads nothing from Cloudflare
    const web = await fetch(`${gateUrl}/`);
    expect(web.headers.get("content-security-policy")).not.toContain("challenges.cloudflare.com");
  });

  it("refuses sign-up without a passing check", async () => {
    const c = new CapClient(gateUrl);
    expect(await statusOf(c.register(newEmail(), PW))).toBe(403);
    expect(await statusOf(c.register(newEmail(), PW, undefined, undefined, undefined, "bad"))).toBe(403);
  });

  it("an operator's invite stands for the check (one use, live only); junk or spent codes are refused", async () => {
    const mint = async () => {
      const r = await fetch(`${gateUrl}/api/admin/invites`, {
        method: "POST",
        headers: { authorization: `Bearer ${inject("adminToken")}`, "content-type": "application/json" },
        body: JSON.stringify({ ttl_seconds: 600 }),
      });
      expect(r.status).toBe(201);
      return ((await r.json()) as { code: string }).code;
    };
    // minting needs the admin key
    expect((await fetch(`${gateUrl}/api/admin/invites`, { method: "POST", body: "{}" })).status).toBe(401);
    const code = await mint();
    const email = newEmail();
    const reg = await new CapClient(gateUrl).register(email, PW, undefined, code);
    // the invite vouches for the address: no mailed link
    expect(reg.emailCheck).toBeUndefined();
    const c = new CapClient(gateUrl);
    await c.login(email, PW);
    expect(await c.emailStatus()).toMatchObject({ verified: true });
    // spent: refused, and not passed on to the check either
    expect(await statusOf(new CapClient(gateUrl).register(newEmail(), PW, undefined, code, undefined, "good"))).toBe(403);
    // well-formed but never issued, or malformed: refused even with a passing check
    expect(await statusOf(new CapClient(gateUrl).register(newEmail(), PW, undefined, "A".repeat(43), undefined, "good"))).toBe(403);
    expect(await statusOf(new CapClient(gateUrl).register(newEmail(), PW, undefined, "junk", undefined, "good"))).toBe(403);
    // expired
    const old = await mint();
    sql(`UPDATE invite SET expires_at = 1 WHERE used_at IS NULL`);
    expect(await statusOf(new CapClient(gateUrl).register(newEmail(), PW, undefined, old))).toBe(403);
    // without an invite the check is still required
    expect(await statusOf(new CapClient(gateUrl).register(newEmail(), PW))).toBe(403);
    // the sign-ups above count against this host's per-IP limit; leave it fresh for the tests that follow
    sql(`DELETE FROM login_limit WHERE key LIKE 'reg:%'`);
  });

  it("an unproven account keeps items but cannot share or use aliases, until the link is pressed", async () => {
    const email = newEmail();
    const c = new CapClient(gateUrl);
    const reg = await c.register(email, PW, undefined, undefined, undefined, "good");
    expect(reg.emailCheck).toBe("sent");
    await c.login(email, PW);
    expect(await c.emailStatus()).toMatchObject({ verified: false });
    expect(typeof (await c.emailStatus()).verifyBy).toBe("number");

    // items work, sharing and aliases do not
    expect(await c.putItem(crypto.randomUUID(), 0, { kind: "login", title: "x", username: "u", password: "p" })).toBe(1);
    expect(await statusOf(c.createSharedVault())).toBe(403);
    expect(await statusOf(c.createAlias("https://example.com/"))).toBe(403);

    // resend waits a minute
    expect(await statusOf(c.resendEmailLink())).toBe(429);

    const token = (await linkToken(email))!;
    expect(token).toBeTruthy();
    // opening the link only shows a button
    const page = await fetch(`${gateUrl}/verify-email?t=${token}`);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('method="post"');
    expect((await c.emailStatus()).verified).toBe(false);
    const post = () => fetch(`${gateUrl}/verify-email`, { method: "POST", body: new URLSearchParams({ t: token }) });
    expect((await post()).status).toBe(200);
    expect((await post()).status).toBe(404);
    expect(await c.emailStatus()).toMatchObject({ verified: true });
    expect(typeof (await c.createSharedVault())).toBe("string");
  });

  it("unproven accounts are removed after 7 days; proven ones stay", async () => {
    const gone = newEmail();
    const kept = newEmail();
    for (const e of [gone, kept]) await new CapClient(gateUrl).register(e, PW, undefined, undefined, undefined, "good");
    const old = Date.now() - 8 * 24 * 3600_000;
    sql(`UPDATE account SET created_at = ${old} WHERE email IN ('${gone}', '${kept}')`);
    sql(`UPDATE account SET email_verified_at = ${old} WHERE email = '${kept}'`);
    expect((await fetch(`${gateUrl}/__scheduled?cron=0+18+*+*+*`)).ok).toBe(true);
    const left = sql<{ email: string }>(`SELECT email FROM account WHERE email IN ('${gone}', '${kept}')`).map((r) => r.email);
    expect(left).toEqual([kept]);
    // a fresh sign-up with the freed address works again
    expect((await new CapClient(gateUrl).register(gone, PW, undefined, undefined, undefined, "good")).emailCheck).toBe("sent");
  });

  it("junk tokens on the confirm page", async () => {
    expect((await fetch(`${gateUrl}/verify-email?t=${"x".repeat(80)}`)).status).toBe(404);
    expect((await fetch(`${gateUrl}/verify-email?t=%3Cscript%3E`)).status).toBe(404);
    expect((await fetch(`${inject("baseUrl")}/verify-email?t=abc`)).status).toBe(404);
  });
});
