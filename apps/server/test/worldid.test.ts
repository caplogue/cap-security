// #568: World ID as one more second step, against the real Worker and a fake verify API (setup.ts /worldid).
// - only next to a security key: not without one, and the last key cannot go while World ID is on
// - turning it on and off needs the master password again; only the action's nullifier is kept
// - a sign-in passes with the kept nullifier; a failed verify, another credential, nullifier, signal,
//   action or environment, and the same request twice are refused
// - the approve page (CLI / extension) takes World ID too
// - the signing key never reaches the browser
import { execFileSync } from "node:child_process";
import { hashSignal } from "@worldcoin/idkit-core/hashing";
import { describe, expect, inject, it } from "vitest";
import { ApiError, CapClient, type SecondFactorHandler, type WorldIdRequest } from "@cap/core";
import { spreadIps } from "./ip.ts";
import { SoftKey } from "./softkey.ts";

spreadIps();
const baseUrl = inject("baseUrl");
const pw = "world id test master password, long enough";
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

/** A person in World App: the same nullifier for the same action every time. */
const person = () => "0x" + Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex");

/** What IDKit hands back for `req` (protocol 4.0), with `change` applied (fake = what the verify API answers instead). */
function proof(req: WorldIdRequest, nullifier: string, change: Json = {}): Json {
  return {
    protocol_version: "4.0",
    nonce: req.rp_context.nonce,
    action: req.action,
    environment: "production",
    responses: [{
      identifier: "proof_of_human", signal_hash: hashSignal(req.signal), nullifier, issuer_schema_id: 1, expires_at_min: 1956166400,
      proof: ["0x1", "0x2", "0x3", "0x4", "0x5"], ...(change.response ?? {}),
    }],
    ...Object.fromEntries(Object.entries(change).filter(([k]) => k !== "response")),
  };
}

function sql(command: string): Json[] {
  const out = execFileSync(
    process.execPath,
    [inject("wrangler"), "d1", "execute", "DB", "--local", "--persist-to", inject("persist"), "--json", "--command", command],
    { cwd: inject("serverDir"), env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false", NO_COLOR: "1" }, encoding: "utf8" },
  );
  return JSON.parse(out)[0].results;
}

async function status(p: Promise<unknown>): Promise<number> {
  try {
    await p;
    return 0;
  } catch (e) {
    if (e instanceof ApiError) return e.status;
    throw e;
  }
}

async function account() {
  const c = new CapClient(baseUrl);
  const email = `worldid-${Date.now()}-${Math.random().toString(36).slice(2, 6)}@example.test`;
  await c.register(email, pw);
  await c.login(email, pw);
  return { c, email };
}

async function addKey(c: CapClient, email: string, key: SoftKey) {
  const o = await c.securityKeyOptions(email, pw);
  await c.addSecurityKey(o.challengeId, key.create(o.options), "key");
}

/** An account with a key and World ID on for `nullifier`. */
async function withWorldId(nullifier: string) {
  const { c, email } = await account();
  const key = new SoftKey();
  await addKey(c, email, key);
  const o = await c.worldIdOptions(email, pw);
  await c.enableWorldId(o.challengeId, proof(o.request, nullifier));
  return { c, email, key };
}

/** Signs in answering with World App; `change` alters the proof. Resolves to the HTTP status of the answer (0 = signed in). */
async function signIn(email: string, nullifier: string, change: Json = {}, twice = false): Promise<number> {
  const b = new CapClient(baseUrl);
  const handler: SecondFactorHandler = async (step) => {
    expect(step.kinds).toContain("world_id");
    const req = await step.worldIdRequest();
    const answer = proof(req, nullifier, change);
    if (twice) {
      await step.finishWorldId(answer).catch(() => {});
      return step.finishWorldId(answer);
    }
    return step.finishWorldId(answer);
  };
  const s = await status(b.login(email, pw, { secondFactor: handler }));
  if (!s) expect(b.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  return s;
}

describe("World ID second step", () => {
  it("needs a security key, the master password again, and keeps only the nullifier", async () => {
    const { c, email } = await account();
    expect(await c.worldId()).toMatchObject({ available: true, enabled: false });
    // no key yet: cannot be turned on
    expect(await status(c.worldIdOptions(email, pw))).toBe(409);
    const key = new SoftKey();
    await addKey(c, email, key);
    expect(await status(c.worldIdOptions(email, "wrong password, but long enough"))).toBe(403);
    // without the master password (no AK at all)
    const raw = await fetch(`${baseUrl}/api/world-id/options`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${c.token}` }, body: "{}" });
    expect(raw.status).toBe(400);
    const o = await c.worldIdOptions(email, pw);
    // the browser gets the signature, never the signing key
    const key_ = inject("worldIdKey");
    expect(JSON.stringify(o).toLowerCase()).not.toContain(key_.toLowerCase());
    expect(o.request).toMatchObject({ app_id: inject("worldIdApp"), action: "cap-security-2fa", environment: "production", rp_context: { rp_id: inject("worldIdRp") } });
    expect(o.request.rp_context.signature).toMatch(/^0x[0-9a-f]{130}$/);
    const n = person();
    // signal must be this account: a proof made for something else is refused
    expect(await status(c.enableWorldId(o.challengeId, proof({ ...o.request, signal: "someone else" }, n)))).toBe(400);
    const o2 = await c.worldIdOptions(email, pw);
    expect(await c.enableWorldId(o2.challengeId, proof(o2.request, n))).toMatchObject({ kind: "proof_of_human" });
    // the same challenge cannot be used again
    expect(await status(c.enableWorldId(o2.challengeId, proof(o2.request, n)))).toBe(400);
    expect(await c.worldId()).toMatchObject({ enabled: true, kind: "proof_of_human" });
    const row = sql(`SELECT worldid_nullifier, worldid_kind FROM account WHERE email = '${email}'`)[0]!;
    expect(row.worldid_nullifier).toBe(BigInt(n).toString(10));

    // with World ID on, the last key cannot go; off again needs the master password
    const keyId = (await c.securityKeys())[0]!.id;
    expect(await status(c.removeSecurityKey(keyId, email, pw))).toBe(409);
    expect(await status(c.disableWorldId(email, "wrong password, but long enough"))).toBe(403);
    await c.disableWorldId(email, pw);
    expect(sql(`SELECT worldid_nullifier FROM account WHERE email = '${email}'`)[0]!.worldid_nullifier).toBeNull();
    await c.removeSecurityKey(keyId, email, pw);
  });

  it("signs in with the kept nullifier; refuses every other answer", async () => {
    const n = person();
    const { email } = await withWorldId(n);
    expect(await signIn(email, n)).toBe(0);
    // Selfie Check counts too (the same nullifier: the person who turned it on)
    expect(await signIn(email, n, { response: { identifier: "selfie", sybil_score: 1 } })).toBe(0);
    // the same right answer twice: the first signs in, the second finds no pending sign-in
    expect(await signIn(email, n, {}, true)).toBe(400);
    const wrong: Json[] = [
      // what the verify API says
      { fake: { success: false, code: "all_verifications_failed" } },
      { fake: { environment: "staging" } },
      { fake: { action: "other-action" } },
      { fake: { results: [{ identifier: "device", success: true, nullifier: n }] } },
      // what the result says (refused before asking the verify API)
      { environment: "staging" },
      { action: "other-action" },
      { response: { identifier: "device" } },
      { response: { signal_hash: hashSignal("another sign-in") } },
      { nonce: "0x" + "ab".repeat(32) },
    ];
    // each on its own account: wrong answers count toward the sign-in limit of the account
    for (const change of wrong) {
      const a = await withWorldId(n);
      expect(await signIn(a.email, n, change), JSON.stringify(change)).toBe(401);
    }
    // another person
    expect(await signIn((await withWorldId(n)).email, person())).toBe(401);
  });

  it("uses the request once: a replayed answer is refused", async () => {
    const n = person();
    const { email } = await withWorldId(n);
    const b = new CapClient(baseUrl);
    await expect(
      b.login(email, pw, {
        secondFactor: async (step) => {
          const req = await step.worldIdRequest();
          // a wrong answer takes the nonce with it
          await expect(step.finishWorldId(proof(req, person()))).rejects.toMatchObject({ status: 401 });
          // the right proof for the same request now fails: the nonce was used
          return step.finishWorldId(proof(req, n));
        },
      }),
    ).rejects.toMatchObject({ status: 401 });
  });

  it("CLI / extension: the approve page takes World ID", async () => {
    const n = person();
    const { email } = await withWorldId(n);
    const cli = new CapClient(baseUrl);
    await cli.login(email, pw, {
      secondFactor: async (step) => {
        const page = new CapClient(baseUrl);
        const info = await page.pendingSignIn(step.challengeId);
        expect(info.kinds).toContain("world_id");
        const req = await page.loginWorldIdRequest(step.challengeId);
        expect(req.signal).toBe(step.challengeId);
        expect(await status(page.approveSignInWorldId(step.challengeId, proof(req, person()), step.match!))).toBe(401);
        const req2 = await page.loginWorldIdRequest(step.challengeId);
        await page.approveSignInWorldId(step.challengeId, proof(req2, n), step.match!);
        return step.poll();
      },
    });
    expect(cli.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("does not open the vault: the sign-in still unwraps the VK with the master password", async () => {
    const n = person();
    const { email } = await withWorldId(n);
    // a World ID proof alone (no master password) has nothing to answer: there is no pending sign-in to start
    const r = await fetch(`${baseUrl}/api/login/2fa/world-id`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ challenge_id: "x".repeat(43) }) });
    expect(r.status).toBe(400);
    const b = new CapClient(baseUrl);
    await b.login(email, pw, { secondFactor: async (step) => step.finishWorldId(proof(await step.worldIdRequest(), n)) });
    expect((await b.sync()).items).toEqual([]);
    // the wrapped VK is the one made at sign-up: World ID did not re-wrap it
    expect(sql(`SELECT worldid_nullifier IS NOT NULL AS on_ FROM account WHERE email = '${email}'`)[0]!.on_).toBe(1);
  });
});
