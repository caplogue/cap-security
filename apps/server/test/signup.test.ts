// v0.28: open sign-up behind Turnstile, and the mailed link that proves the address.
import { CAP_VERSION } from "../src/version.ts";
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, newDeviceKey } from "@cap/core";
import { readFileSync } from "node:fs";
import { join } from "node:path";
// the CSP report address of this build (empty in an edition that reports nowhere)
const CSP_REPORT = /const CSP_REPORT = "([^"]*)"/.exec(readFileSync(join(__dirname, "../src/index.ts"), "utf8"))![1]!;
const expectReport = (csp: string | null) => (CSP_REPORT ? expect(csp).toContain(`report-uri ${CSP_REPORT}`) : expect(csp).not.toContain("report-uri"));

const gateUrl = inject("gateUrl");
const fakeCfUrl = inject("fakeCfUrl");
const PW = "a long enough master password for tests";

function sql<T>(query: string, persist = inject("gatePersist")): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", persist, "--json", "--command", query],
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
    expectReport(csp);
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
    expect(await c.accountStatus()).toEqual({ verified: true, verifyBy: null, keyOnly: false });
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

  it("監査 T-08 (#1547): an unproven account cannot sign in (the wrong password's answer) until the link is pressed", async () => {
    // the raw answer of a call, as the client got it
    // the server answers about 8 % of unknown addresses as using a device key (FAKE_DK_PER_256 in
    // src/prelogin.ts), and a client without one stops at DeviceKeyRequired before /api/login. This
    // client holds a device key for every address, so every call reaches /api/login (an account without
    // a device key never reads it)
    const anyDeviceKey = newDeviceKey();
    const rawOf = async (path: string, run: (c: CapClient) => Promise<unknown>) => {
      const c = new CapClient(gateUrl);
      c.deviceKeys = { get: () => anyDeviceKey, set: () => {}, remove: () => {} };
      let got: { status: number; body: Record<string, unknown> } | null = null;
      c.fetch = async (input, init) => {
        const r = await globalThis.fetch(input, init);
        if (String(input).endsWith(path)) got = { status: r.status, body: (await r.clone().json()) as Record<string, unknown> };
        return r;
      };
      let err: unknown = null;
      await run(c).catch((e: unknown) => {
        err = e;
      });
      if (!got) throw new Error(`${path} was not reached: ${String(err)}`);
      return got;
    };
    const login = (email: string, pw = PW) => rawOf("/api/login", (c) => c.login(email, pw));
    const email = newEmail();
    const c = new CapClient(gateUrl);
    const reg = await c.register(email, PW, undefined, undefined, undefined, "good");
    expect(reg.emailCheck).toBe("sent");
    // pre:<ip> too: this server's prelogin budget is shared with the other files that use it; spent, the
    // client stops at prelogin (429) and never reaches /api/login
    sql(`DELETE FROM login_limit WHERE key LIKE 'e:%' OR key LIKE 'ew:%' OR key LIKE 'ip:%' OR key LIKE 'pre:%'`);

    // its own password: the same status and body as a wrong password, and as an address with no account
    const own = await login(email);
    const wrong = await login(email, PW + " wrong");
    const nobody = await login(newEmail());
    expect(own.status).toBe(401);
    expect(own).toEqual(wrong);
    expect(own).toEqual(nobody);
    // so a taken address and a new one look alike right through to signing in (sign-up with a taken one: 201 too)
    const owner = newEmail();
    await new CapClient(gateUrl).register(owner, PW, undefined, undefined, undefined, "good");
    sql(`UPDATE account SET email_verified_at = ${Date.now()} WHERE email = '${owner}'`);
    await new CapClient(gateUrl).register(owner, "someone else's password for this", undefined, undefined, undefined, "good");
    expect(await login(owner, "someone else's password for this")).toEqual(own);
    // the recovery code is refused alike while the address is unproven
    expect(await statusOf(new CapClient(gateUrl).recover(email, reg.recoveryCode, "a new long enough master password"))).toBe(401);
    expect(sql<{ kind: string }>(`SELECT kind FROM audit WHERE kind = 'login_unverified'`).length).toBeGreaterThan(0);
    sql(`DELETE FROM login_limit WHERE key LIKE 'e:%' OR key LIKE 'ew:%' OR key LIKE 'ip:%' OR key LIKE 'pre:%'`);

    const token = (await linkToken(email))!;
    expect(token).toBeTruthy();
    // opening the link only shows a button
    const page = await fetch(`${gateUrl}/verify-email?t=${token}`);
    expect(page.status).toBe(200);
    // #3365: the form page says same-origin (no-referrer would make a browser post it with "Origin: null")
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    expect(await page.text()).toContain('method="post"');
    expect(await statusOf(new CapClient(gateUrl).login(email, PW))).toBe(401);
    const post = () => fetch(`${gateUrl}/verify-email`, { method: "POST", body: new URLSearchParams({ t: token }) });
    expect((await post()).status).toBe(200);
    expect((await post()).status).toBe(404);
    // pressed: the owner signs in with the same password, and the whole vault is open
    await c.login(email, PW);
    expect(await c.emailStatus()).toMatchObject({ verified: true });
    expect(typeof (await c.createSharedVault())).toBe("string");

    // a session from before this rule (an account made unproven again here): items only, no sharing or aliases
    sql(`UPDATE account SET email_verified_at = NULL WHERE email = '${email}'`);
    expect(await c.putItem(crypto.randomUUID(), 0, { kind: "login", title: "x", username: "u", password: "p" })).toBe(1);
    expect(await statusOf(c.createSharedVault())).toBe(403);
    expect(await statusOf(c.createAlias("https://example.com/"))).toBe(403);
    // resend from a session waits a minute after the last link
    sql(`UPDATE account SET email_sent_at = ${Date.now()} WHERE email = '${email}'`);
    expect(await statusOf(c.resendEmailLink())).toBe(429);
    sql(`UPDATE account SET email_verified_at = ${Date.now()} WHERE email = '${email}'`);
  });

  it("監査 T-08 (#1547): a new link from the sign-in screen answers alike for every address", async () => {
    const resend = (email: string) =>
      fetch(`${gateUrl}/api/email/resend`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email }) });
    const links = async (to: string) =>
      ((await (await fetch(`${fakeCfUrl}/__calls`)).json()) as Call[]).filter((x) => x.path === "/relay/plain" && x.body?.to === to && /verify-email\?t=/.test(x.body?.text ?? "")).length;
    const unproven = newEmail();
    const proven = newEmail();
    for (const e of [unproven, proven]) await new CapClient(gateUrl).register(e, PW, undefined, undefined, undefined, "good");
    sql(`UPDATE account SET email_verified_at = ${Date.now()} WHERE email = '${proven}'`);
    // the link mailed at sign-up is a minute old
    sql(`UPDATE account SET email_sent_at = email_sent_at - 61000 WHERE email IN ('${unproven}', '${proven}')`);
    const before = { unproven: await links(unproven), proven: await links(proven) };
    const answers = [];
    for (const e of [unproven, proven, newEmail()]) {
      const r = await resend(e);
      answers.push({ status: r.status, body: await r.json() });
    }
    expect(answers[0]).toEqual({ status: 202, body: { ok: true } });
    expect(answers[1]).toEqual(answers[0]);
    expect(answers[2]).toEqual(answers[0]);
    // only the unproven address got a new link; a second ask within the minute sends nothing, and says the same
    expect(await links(unproven)).toBe(before.unproven + 1);
    expect(await links(proven)).toBe(before.proven);
    const again = await resend(unproven);
    expect({ status: again.status, body: await again.json() }).toEqual(answers[0]);
    expect(await links(unproven)).toBe(before.unproven + 1);
    // the new link works and lets the owner in
    const token = (await linkToken(unproven))!;
    expect((await fetch(`${gateUrl}/verify-email`, { method: "POST", body: new URLSearchParams({ t: token }) })).status).toBe(200);
    await new CapClient(gateUrl).login(unproven, PW);
    // junk, and a server without the email check
    expect((await resend("not an address")).status).toBe(400);
    expect((await fetch(`${inject("baseUrl")}/api/email/resend`, { method: "POST", body: JSON.stringify({ email: unproven }) })).status).toBe(404);
    sql(`DELETE FROM login_limit WHERE key LIKE 'reg:%' OR key LIKE 'emailresend:%'`);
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

  it("監査 T-08: a taken address gets the same answer as a new one; its owner gets one notice an hour", async () => {
    // the raw answer of POST /api/register, as the client got it
    const raw = async (email: string) => {
      const c = new CapClient(gateUrl);
      let got: { status: number; body: Record<string, unknown> } | null = null;
      c.fetch = async (input, init) => {
        const r = await globalThis.fetch(input, init);
        if (String(input).endsWith("/api/register")) got = { status: r.status, body: (await r.clone().json()) as Record<string, unknown> };
        return r;
      };
      await c.register(email, PW, undefined, undefined, undefined, "good");
      return got!;
    };
    const notices = async (to: string) =>
      ((await (await fetch(`${fakeCfUrl}/__calls`)).json()) as Call[]).filter(
        (x) => x.path === "/relay/plain" && x.body?.to === to && /tried to create an account/.test(x.body?.text ?? ""),
      ).length;
    const taken = newEmail();
    const fresh = newEmail();
    const first = await raw(taken);
    expect(first.status).toBe(201);
    const again = await raw(taken);
    const other = await raw(fresh);
    expect(again.status).toBe(other.status);
    expect(Object.keys(again.body).sort()).toEqual(Object.keys(other.body).sort());
    expect(again.body.email_check).toBe("sent");
    expect(other.body.email_check).toBe("sent");
    // the owner's account is untouched, and nothing new was made for the address
    expect(sql<{ n: number }>(`SELECT COUNT(*) AS n FROM account WHERE email = '${taken}'`)[0]!.n).toBe(1);
    expect(sql<{ id: string }>(`SELECT id FROM account WHERE email = '${taken}'`)[0]!.id).toBe(first.body.account_id);
    // the owner got one notice; a second try within the hour sends none; a new address got none
    expect(await notices(taken)).toBe(1);
    expect((await raw(taken)).status).toBe(201);
    expect(await notices(taken)).toBe(1);
    expect(await notices(fresh)).toBe(0);
    // after the hour, the next try mails again
    sql(`UPDATE login_limit SET window_start = window_start - 3600000 WHERE key LIKE 'regtaken:%'`);
    await raw(taken);
    expect(await notices(taken)).toBe(2);
    sql(`DELETE FROM login_limit WHERE key LIKE 'reg:%'`);
  });

  it("without the email check (self-hosted) a taken address is still a plain 409", async () => {
    const email = newEmail();
    // the plain server is shared with the other test files: start from a fresh per-IP sign-up count
    sql(`DELETE FROM login_limit WHERE key LIKE 'reg:%'`, inject("persist"));
    await new CapClient(inject("baseUrl")).register(email, PW);
    expect(await statusOf(new CapClient(inject("baseUrl")).register(email, PW))).toBe(409);
  });

  it("junk tokens on the confirm page", async () => {
    expect((await fetch(`${gateUrl}/verify-email?t=${"x".repeat(80)}`)).status).toBe(404);
    expect((await fetch(`${gateUrl}/verify-email?t=%3Cscript%3E`)).status).toBe(404);
    expect((await fetch(`${inject("baseUrl")}/verify-email?t=abc`)).status).toBe(404);
  });
});
