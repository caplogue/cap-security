// v0.25: company sign-in (OpenID Connect, src/sso.ts + src/routes/sso.ts) and SCIM 2.0
// provisioning (src/routes/scim.ts). The ssoUrl server runs SIGNUP=sso, SSO_REQUIRED=1 and a
// SCIM token against the fake identity provider in test/setup.ts (fakeIdp).
import { execFileSync } from "node:child_process";
import { describe, expect, inject, it } from "vitest";
import { spreadIps } from "./ip.ts";
import { CapClient } from "@cap/core";

spreadIps();
const ssoUrl = inject("ssoUrl");
const baseUrl = inject("baseUrl");
const scimToken = inject("scimToken");
const pw = "sso test master password, long enough";

function sql<T>(query: string): T[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("ssoPersist"), "--json", "--command", query],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return (JSON.parse(out) as { results: T[] }[])[0]!.results;
}

const newEmail = (tag: string) => `sso-${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@corp.example.test`;

/** The flow cookie /api/sso/start set (#1479), as a Cookie header the browser would send back. */
const flowCookieOf = (start: Response) => (start.headers.get("set-cookie") ?? "").split(";")[0]!;

/** Runs the browser part: /api/sso/start → fake IdP → /api/sso/callback. Returns the final fragment. */
async function signIn(email: string, extra: Record<string, string> = {}, mode = "web"): Promise<string> {
  const start = await fetch(`${ssoUrl}/api/sso/start?mode=${mode}`, { redirect: "manual" });
  expect(start.status).toBe(302);
  const authz = new URL(start.headers.get("location")!);
  expect(authz.searchParams.get("code_challenge_method")).toBe("S256");
  // #1474: every sign-in asks the provider for a sign-in no older than 10 minutes
  expect(authz.searchParams.get("max_age")).toBe("600");
  authz.searchParams.set("test_email", email);
  for (const [k, v] of Object.entries(extra)) authz.searchParams.set(k, v);
  const idp = await fetch(authz, { redirect: "manual" });
  expect(idp.status).toBe(302);
  const cb = await fetch(idp.headers.get("location")!, { redirect: "manual", headers: { cookie: flowCookieOf(start) } });
  expect(cb.status).toBe(302);
  return new URL(cb.headers.get("location")!, ssoUrl).hash.slice(1);
}
const ticketOf = async (email: string, mode = "web") => {
  const frag = await signIn(email, {}, mode);
  const [k, v] = frag.split("=");
  expect(k).toBe(mode === "code" ? "sso-code" : "sso");
  return v!;
};

const scim = (method: string, path: string, body?: unknown, token = scimToken) =>
  fetch(`${ssoUrl}/api/scim/v2${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/scim+json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const provision = async (email: string) => {
  const r = await scim("POST", "/Users", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: email, externalId: `ext-${email}` });
  expect(r.status).toBe(201);
  return (await r.json()) as { id: string; userName: string; active: boolean };
};

/** Provisioned, signed up through SSO and signed in. */
async function member(tag: string) {
  const email = newEmail(tag);
  const u = await provision(email);
  const c = new CapClient(ssoUrl);
  await c.register(email, pw, undefined, undefined, await ticketOf(email));
  await c.login(email, pw, { ssoTicket: await ticketOf(email) });
  return { c, email, scimId: u.id };
}

describe("SSO (OpenID Connect)", () => {
  it("is off on a server without SSO_*", async () => {
    expect((await fetch(`${baseUrl}/api/sso/start`, { redirect: "manual" })).status).toBe(404);
    expect((await fetch(`${baseUrl}/api/scim/v2/Users`, { headers: { authorization: `Bearer ${scimToken}` } })).status).toBe(404);
    const h = (await (await fetch(`${baseUrl}/api/health`)).json()) as { sso: { on: boolean } };
    expect(h.sso.on).toBe(false);
  });

  it("health says SSO is on and required", async () => {
    const h = (await (await fetch(`${ssoUrl}/api/health`)).json()) as { sso: { on: boolean; required: boolean } };
    expect(h.sso).toEqual({ on: true, required: true });
  });

  it("a verified sign-in gives a single-use ticket for that email; the code mode gives a code", async () => {
    const email = newEmail("ticket");
    const t = await ticketOf(email);
    const c = new CapClient(ssoUrl);
    expect(await c.ssoTicketEmail(t)).toBe(email);
    expect(await c.ssoTicketEmail(await ticketOf(email, "code"))).toBe(email);
    expect(c.ssoStartUrl("code")).toBe(`${ssoUrl}/api/sso/start?mode=code`);
    const bad = await fetch(`${ssoUrl}/api/sso/ticket`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ ticket: "x".repeat(43) }) });
    expect(bad.status).toBe(400);
  });

  it("refuses what the provider did not vouch for properly", async () => {
    expect(await signIn(newEmail("deny"), { test_deny: "1" })).toBe("sso-error=denied");
    expect(await signIn(newEmail("unverified"), { test_verified: "false" })).toBe("sso-error=provider");
    // audit T-22: only email_verified true counts, and only the email claim
    expect(await signIn(newEmail("unverified-str"), { test_verified: '"false"' })).toBe("sso-error=provider");
    expect(await signIn(newEmail("no-claim"), { test_verified: "none" })).toBe("sso-error=provider");
    expect(await signIn(newEmail("upn-only"), { test_no_email: "1" })).toBe("sso-error=provider");
    expect(await signIn(newEmail("aud"), { test_aud: "someone-else" })).toBe("sso-error=provider");
    expect(await signIn(newEmail("nonce"), { test_nonce: "wrong" })).toBe("sso-error=provider");
    expect(await signIn(newEmail("kid"), { test_kid: "unknown" })).toBe("sso-error=provider");
    // #1474 (ASVS V6.8.4・V7.1.3): a sign-in at the provider older than max_age, or one with no auth_time
    expect(await signIn(newEmail("stale"), { test_auth_age: "3600" })).toBe("sso-error=provider");
    expect(await signIn(newEmail("no-auth-time"), { test_auth_age: "none" })).toBe("sso-error=provider");
    expect((await signIn(newEmail("fresh"), { test_auth_age: "300" })).split("=")[0]).toBe("sso");
    // #1480 (ASVS V9.2.1): nbf in the future beyond the 60 s skew is refused; within it, or in the past, accepted
    expect(await signIn(newEmail("nbf-future"), { test_nbf: "3600" })).toBe("sso-error=provider");
    expect((await signIn(newEmail("nbf-skew"), { test_nbf: "30" })).split("=")[0]).toBe("sso");
    expect((await signIn(newEmail("nbf-past"), { test_nbf: "-60" })).split("=")[0]).toBe("sso");
    // a state that was never started, or is used twice
    const cb = await fetch(`${ssoUrl}/api/sso/callback?state=nope&code=x`, { redirect: "manual" });
    expect(new URL(cb.headers.get("location")!, ssoUrl).hash).toBe("#sso-error=expired");
  });

  it("the state is bound to the browser that started it (ASVS V10.1.2・V10.2.1, #1479)", async () => {
    const email = newEmail("bound");
    // the attacker starts a flow and signs in at the provider in their own browser
    const start = await fetch(`${ssoUrl}/api/sso/start?mode=web`, { redirect: "manual" });
    const set = start.headers.get("set-cookie") ?? "";
    expect(set).toMatch(/^(__Host-)?cap_sso=[0-9a-f]{64};/);
    expect(set).toMatch(/HttpOnly/);
    expect(set).toMatch(/SameSite=Lax/);
    expect(set).toMatch(/Max-Age=600/);
    const authz = new URL(start.headers.get("location")!);
    expect(set.split(";")[0]!.split("=")[1]).toBe(
      Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(authz.searchParams.get("state")!))).toString("hex"),
    );
    authz.searchParams.set("test_email", email);
    const idp = await fetch(authz, { redirect: "manual" });
    const cbUrl = idp.headers.get("location")!;
    const at = (r: Response) => new URL(r.headers.get("location")!, ssoUrl).hash;
    // the victim's browser opens that callback: no cookie, or the cookie of a flow of its own
    expect(at(await fetch(cbUrl, { redirect: "manual" }))).toBe("#sso-error=expired");
    const own = await fetch(`${ssoUrl}/api/sso/start?mode=web`, { redirect: "manual" });
    expect(at(await fetch(cbUrl, { redirect: "manual", headers: { cookie: flowCookieOf(own) } }))).toBe("#sso-error=expired");
    // the refusal did not spend the flow: the browser that started it still finishes it, once
    const ok = await fetch(cbUrl, { redirect: "manual", headers: { cookie: flowCookieOf(start) } });
    expect(at(ok).split("=")[0]).toBe("#sso");
    expect(ok.headers.get("set-cookie") ?? "").toMatch(/Max-Age=0/);
    expect(at(await fetch(cbUrl, { redirect: "manual", headers: { cookie: flowCookieOf(start) } }))).toBe("#sso-error=expired");
  });

  it("email_verified given as the string \"true\" counts as verified (audit T-22)", async () => {
    expect((await signIn(newEmail("verified-str"), { test_verified: '"true"' })).split("=")[0]).toBe("sso");
  });

  it("sign-up needs a ticket for the same email and a SCIM user; the ticket works once", async () => {
    const email = newEmail("signup");
    const c = new CapClient(ssoUrl);
    await expect(c.register(email, pw)).rejects.toThrow(/sso required/);
    // not provisioned yet
    await expect(c.register(email, pw, undefined, undefined, await ticketOf(email))).rejects.toThrow(/not provisioned/);
    await provision(email);
    // a ticket for someone else
    await expect(c.register(email, pw, undefined, undefined, await ticketOf(newEmail("other")))).rejects.toThrow();
    const t = await ticketOf(email);
    await c.register(email, pw, undefined, undefined, t);
    await expect(new CapClient(ssoUrl).register(email, pw, undefined, undefined, t)).rejects.toThrow();
    // the sign-up's ticket also opens the first sign-in of that account, once
    await c.login(email, pw, { ssoTicket: t });
    await expect(new CapClient(ssoUrl).login(email, pw, { ssoTicket: t })).rejects.toThrow(/sso required/);
  });

  it("sign-in needs a fresh ticket; passkey sign-in is closed while SSO is required", async () => {
    const { email } = await member("login");
    const c = new CapClient(ssoUrl);
    await expect(c.login(email, pw)).rejects.toThrow(/sso required/);
    const t = await ticketOf(email);
    await expect(c.login(email, "wrong password, still long enough", { ssoTicket: t })).rejects.toThrow();
    // a wrong password does not spend the ticket
    await c.login(email, pw, { ssoTicket: t });
    await expect(new CapClient(ssoUrl).login(email, pw, { ssoTicket: t })).rejects.toThrow();
    const pk = await fetch(`${ssoUrl}/api/passkey/login/options`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(pk.status).toBe(403);
  });
});

describe("SCIM 2.0", () => {
  it("needs the bearer token", async () => {
    expect((await scim("GET", "/Users", undefined, "x".repeat(43))).status).toBe(401);
    const r = await scim("GET", "/ServiceProviderConfig");
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("application/scim+json");
  });

  it("creates, finds by userName and externalId, refuses duplicates and odd filters", async () => {
    const email = newEmail("crud");
    const u = await provision(email);
    expect(u.active).toBe(true);
    expect((await scim("POST", "/Users", { userName: email })).status).toBe(409);
    expect((await scim("POST", "/Users", { userName: "not an email" })).status).toBe(400);
    const byName = (await (await scim("GET", `/Users?filter=${encodeURIComponent(`userName eq "${email}"`)}`)).json()) as { totalResults: number; Resources: { id: string }[] };
    expect(byName.totalResults).toBe(1);
    expect(byName.Resources[0]!.id).toBe(u.id);
    const byExt = (await (await scim("GET", `/Users?filter=${encodeURIComponent(`externalId eq "ext-${email}"`)}`)).json()) as { totalResults: number };
    expect(byExt.totalResults).toBe(1);
    expect((await scim("GET", `/Users?filter=${encodeURIComponent('name.givenName sw "a"')}`)).status).toBe(400);
    expect((await scim("GET", `/Users/${u.id}`)).status).toBe(200);
    expect((await scim("GET", "/Users/nope")).status).toBe(404);
  });

  it("turning a person off ends their sessions and stops sign-in; turning on lets them back", async () => {
    const { c, email, scimId } = await member("off");
    expect((await fetch(`${ssoUrl}/api/vaults`, { headers: { authorization: `Bearer ${c.token}` } })).status).toBe(200);
    const off = await scim("PATCH", `/Users/${scimId}`, {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      Operations: [{ op: "replace", value: { active: "False" } }],
    });
    expect(off.status).toBe(200);
    expect(((await off.json()) as { active: boolean }).active).toBe(false);
    expect((await fetch(`${ssoUrl}/api/vaults`, { headers: { authorization: `Bearer ${c.token}` } })).status).toBe(401);
    await expect(new CapClient(ssoUrl).login(email, pw, { ssoTicket: await ticketOf(email) })).rejects.toThrow(/disabled/);
    expect(sql<{ d: number | null }>(`SELECT disabled_at AS d FROM account WHERE email = '${email}'`)[0]!.d).not.toBeNull();

    const on = await scim("PATCH", `/Users/${scimId}`, {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
      Operations: [{ op: "replace", path: "active", value: true }],
    });
    expect(on.status).toBe(200);
    await new CapClient(ssoUrl).login(email, pw, { ssoTicket: await ticketOf(email) });
  });

  it("delete disables the account and removes the SCIM user", async () => {
    const { email, scimId } = await member("del");
    expect((await scim("DELETE", `/Users/${scimId}`)).status).toBe(204);
    expect((await scim("GET", `/Users/${scimId}`)).status).toBe(404);
    await expect(new CapClient(ssoUrl).login(email, pw, { ssoTicket: await ticketOf(email) })).rejects.toThrow(/disabled/);
  });

  it("a userName of someone who already has an account cannot be changed", async () => {
    const { scimId } = await member("rename");
    const r = await scim("PUT", `/Users/${scimId}`, { userName: newEmail("renamed"), active: true });
    expect(r.status).toBe(409);
    // a SCIM user with no account yet can be renamed
    const u = await provision(newEmail("norename"));
    const to = newEmail("renamed2");
    const ok = await scim("PUT", `/Users/${u.id}`, { userName: to, active: true });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { userName: string }).userName).toBe(to);
  });
});

describe("SSO_TRUST_EMAIL=1 (a provider that never says email_verified, audit T-22)", () => {
  const trustUrl = inject("ssoTrustUrl");
  async function signInAt(base: string, email: string, extra: Record<string, string>): Promise<string> {
    const start = await fetch(`${base}/api/sso/start?mode=web`, { redirect: "manual" });
    const authz = new URL(start.headers.get("location")!);
    authz.searchParams.set("test_email", email);
    for (const [k, v] of Object.entries(extra)) authz.searchParams.set(k, v);
    const idp = await fetch(authz, { redirect: "manual" });
    const cb = await fetch(idp.headers.get("location")!, { redirect: "manual", headers: { cookie: flowCookieOf(start) } });
    expect(cb.status).toBe(302);
    return new URL(cb.headers.get("location")!, base).hash.slice(1);
  }

  it("accepts a token with an email and no email_verified", async () => {
    expect((await signInAt(trustUrl, newEmail("trust-none"), { test_verified: "none" })).split("=")[0]).toBe("sso");
    expect((await signInAt(trustUrl, newEmail("trust-true"), {})).split("=")[0]).toBe("sso");
  });

  it("still refuses email_verified false and a token without the email claim", async () => {
    expect(await signInAt(trustUrl, newEmail("trust-false"), { test_verified: "false" })).toBe("sso-error=provider");
    expect(await signInAt(trustUrl, newEmail("trust-upn"), { test_verified: "none", test_no_email: "1" })).toBe("sso-error=provider");
  });
});
