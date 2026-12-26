// #2473: a refused World ID proof leaves one line in Workers Logs that says which check refused it and the shape
// of what came, and never a value of the proof (proof, nullifier, nonce, signal, signal hash) or the account.
// - every check of judgeWorldId has its own name, in the order the checks run
// - the verify API's status, code and detail text are in the line; long numbers in that text are cut out
// - what the real IDKit can hand back (4.0, 3.0 legacy bound to no signal, a session result) is told apart
// - both flows write the line: turning it on (checkWorldId) and a sign-in (verifyWorldIdAnswer)
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hashSignal } from "@worldcoin/idkit-core/hashing";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { WorldIdConfig } from "../src/config.ts";
import { resetBreakers } from "../src/outbound.ts";
import { WORLDID_ACTION, checkWorldId, judgeWorldId, worldIdLogLine, worldIdResultShape } from "../src/worldid.ts";

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const cfg: WorldIdConfig = { appId: "app_0123456789abcdef", rpId: "rp_0123456789abcdef", signingKey: "11".repeat(32), verifyBase: "https://developer.world.org" };
// values that must never show up in a line
const NONCE = "0x00" + "a1b2c3d4e5".repeat(6) + "f0";
const SIGNAL = "account-id-Zq9-secret-signal-value-0123456789abc";
const NULLIFIER = "0x0" + "7e57ab1e".repeat(7) + "c0ffee1";
const PROOF = ["918273645546372819", "0x2f00ba5eba11", "3141592653589793238462643383279", "2718281828459045235360287471352", "1618033988749894848204586834365"];
const SECRETS = [NONCE, NONCE.slice(2), SIGNAL, NULLIFIER, NULLIFIER.slice(2), BigInt(NULLIFIER).toString(10), hashSignal(SIGNAL), hashSignal(SIGNAL).slice(2), ...PROOF, "merkle-root-0xfeedface0123456789"];

function result(change: Json = {}): Json {
  return {
    protocol_version: "4.0",
    nonce: NONCE,
    action: WORLDID_ACTION,
    environment: "production",
    responses: [{ identifier: "proof_of_human", signal_hash: hashSignal(SIGNAL), nullifier: NULLIFIER, issuer_schema_id: 1, expires_at_min: 1956166400, proof: PROOF, ...(change.response ?? {}) }],
    ...Object.fromEntries(Object.entries(change).filter(([k]) => k !== "response")),
  };
}

/** The verify API answers `body` with `status` (a string body = not JSON; an Error = the network fails). */
function portal(status: number, body: unknown) {
  const f = vi.fn(async () => {
    if (body instanceof Error) throw body;
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", f);
  return f;
}
const good = (change: Json = {}) => ({ success: true, action: WORLDID_ACTION, environment: "production", nullifier: NULLIFIER, results: [{ identifier: "proof_of_human", success: true, nullifier: NULLIFIER }], ...change });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetBreakers();
});

describe("World ID: why a proof was refused", () => {
  it("names the check of the result that refused it, before asking the verify API", async () => {
    const cases: [unknown, string][] = [
      [null, "not_object"],
      [[result()], "not_object"],
      [result({ action: "other-action" }), "action"],
      [result({ action: undefined }), "action"], // a 3.0 result may come without one
      [result({ environment: "staging" }), "environment"],
      [result({ session_id: "session_" + "0".repeat(128) }), "session_id"],
      [result({ nonce: 5 }), "nonce_type"],
      [result({ nonce: "0x" + "ab".repeat(32) }), "nonce_mismatch"],
      [result({ responses: [] }), "responses_count"],
      [result({ responses: "x" }), "responses_count"],
      [result({ responses: [null] }), "response_shape"],
      [result({ response: { identifier: "device" } }), "identifier"],
      [result({ response: { signal_hash: hashSignal("another sign-in") } }), "signal_hash"],
      [result({ response: { signal_hash: undefined } }), "signal_hash"],
    ];
    const f = portal(200, good());
    for (const [r, why] of cases) expect((await judgeWorldId(cfg, r, NONCE, SIGNAL)).why, JSON.stringify(r)?.slice(0, 80)).toBe(why);
    expect(f).not.toHaveBeenCalled();
  });

  it("names the check of the verify API's answer that refused it", async () => {
    const cases: [number, unknown, string][] = [
      [200, new Error("connect failed"), "portal_fetch"],
      [400, { success: false, code: "all_verifications_failed", detail: "All proof verifications failed.", results: [{ identifier: "proof_of_human", success: false, code: "verification_failed", detail: "execution reverted" }] }, "portal_http"],
      [404, { success: false, code: "not_found", detail: "App not found or no longer active." }, "portal_http"],
      [502, "<html>bad gateway</html>", "portal_http"],
      [200, "not json", "portal_not_json"],
      [200, good({ success: false }), "portal_success"],
      [200, good({ environment: "staging" }), "portal_environment"],
      [200, good({ environment: undefined }), "portal_environment"],
      [200, good({ action: "other-action" }), "portal_action"],
      [200, good({ results: [{ identifier: "proof_of_human", success: false, code: "verification_failed" }] }), "results_none_passed"],
      [200, good({ results: [{ identifier: "device", success: true, nullifier: NULLIFIER }] }), "results_identifier"],
      [200, good({ results: [{ identifier: "proof_of_human", success: true, nullifier: "not a number" }] }), "nullifier_form"],
      [200, good({ results: [], nullifier: undefined }), "nullifier_form"],
    ];
    for (const [status, body, why] of cases) {
      portal(status, body);
      const j = await judgeWorldId(cfg, result(), NONCE, SIGNAL);
      expect(j.why, JSON.stringify(body)?.slice(0, 80)).toBe(why);
      expect(j.proof).toBeNull();
      resetBreakers();
    }
    portal(200, good());
    expect(await judgeWorldId(cfg, result(), NONCE, SIGNAL)).toMatchObject({ why: "ok", proof: { nullifier: BigInt(NULLIFIER).toString(10), kind: "proof_of_human" } });
  });

  it("the line carries the verify API's status, code and detail, and what the result looked like", async () => {
    portal(400, {
      success: false, code: "all_verifications_failed", detail: "All proof verifications failed.",
      results: [{ identifier: "proof_of_human", success: false, code: "invalid_format", detail: "This attribute is improperly formatted.", attribute: "proof" }],
    });
    const j = await judgeWorldId(cfg, result(), NONCE, SIGNAL);
    const line = JSON.parse(worldIdLogLine("enable", j.why, j.shape));
    expect(line).toMatchObject({
      worldid: "enable",
      why: "portal_http",
      result: {
        pv: "4.0", action: "ours", env: "production", session: false, nonce: "ours", n: 1,
        keys: ["action", "environment", "nonce", "protocol_version", "responses"],
        responses: [{ id: "proof_of_human", signal: "ours", nullifier: "hex", proof: "array5", schema: 1 }],
      },
      portal: {
        http: 400, success: false, code: "all_verifications_failed", detail: "All proof verifications failed.", n: 1,
        results: [{ id: "proof_of_human", success: false, code: "invalid_format", detail: "This attribute is improperly formatted.", attribute: "proof", nullifier: "none" }],
      },
    });
    // the network failing: our own message, no status
    portal(200, new Error("connect failed"));
    const k = await judgeWorldId(cfg, result(), NONCE, SIGNAL);
    expect(k.shape.portal).toEqual({ error: "Error: connect failed" });
  });

  it("tells the results the real IDKit can hand back apart", () => {
    // 3.0 legacy from a constraints request: IDKit binds it to no signal (hashSignal("")) and names the level
    const legacy = { protocol_version: "3.0", nonce: NONCE, action: WORLDID_ACTION, environment: "production", responses: [{ identifier: "orb", signal_hash: hashSignal(""), proof: "0x" + "ab".repeat(256), merkle_root: "0x" + "cd".repeat(32), nullifier: NULLIFIER }] };
    expect(worldIdResultShape(legacy, NONCE, SIGNAL)).toMatchObject({ pv: "3.0", responses: [{ id: "orb", signal: "empty", proof: "string", nullifier: "hex", keys: ["identifier", "merkle_root", "nullifier", "proof", "signal_hash"] }] });
    // 4.0 with the nullifier in decimal, Selfie Check with its integrity bundle, no signal hash at all, "0x0"
    const v4 = result({ integrity_bundle: { version: 2 }, response: { identifier: "selfie", issuer_schema_id: 11, sybil_score: 3, nullifier: BigInt(NULLIFIER).toString(10), signal_hash: undefined } });
    expect(worldIdResultShape(v4, NONCE, SIGNAL)).toMatchObject({ pv: "4.0", keys: expect.arrayContaining(["integrity_bundle"]), responses: [{ id: "selfie", signal: "none", nullifier: "dec", schema: 11, keys: expect.arrayContaining(["sybil_score"]) }] });
    expect(worldIdResultShape(result({ response: { signal_hash: "0x0" } }), NONCE, SIGNAL)).toMatchObject({ responses: [{ signal: "zero" }] });
    // a session result: no action, a session id
    expect(worldIdResultShape(result({ action: undefined, session_id: "session_" + "1".repeat(128) }), NONCE, SIGNAL)).toMatchObject({ action: "none", session: true });
    expect(worldIdResultShape("x", NONCE, SIGNAL)).toEqual({ result: "string" });
  });

  it("never writes a value of the proof, the nonce, the signal or what the verify API echoes of them", async () => {
    const lines: string[] = [];
    const answers: [number, unknown][] = [
      [200, good()],
      [200, good({ results: [{ identifier: "proof_of_human", success: true, nullifier: "x" + NULLIFIER }] })],
      // a detail text that quotes numbers back
      [400, { success: false, code: "all_verifications_failed", detail: `nullifier ${NULLIFIER} (${BigInt(NULLIFIER).toString(10)}) for nonce ${NONCE} failed`, message: `signal ${hashSignal(SIGNAL)}`, results: [{ identifier: "proof_of_human", success: false, code: NULLIFIER, detail: PROOF.join(" "), attribute: NONCE }] }],
      [200, new Error(`fetch failed for ${NULLIFIER}`)],
    ];
    for (const [status, body] of answers) {
      portal(status, body);
      const j = await judgeWorldId(cfg, result({ response: { merkle_root: "merkle-root-0xfeedface0123456789" } }), NONCE, SIGNAL);
      lines.push(worldIdLogLine("signin", j.why, j.shape));
      resetBreakers();
    }
    // refused before the verify API, with odd values where names are expected
    for (const r of [result({ nonce: NULLIFIER }), result({ response: { identifier: NULLIFIER } }), result({ response: { signal_hash: NULLIFIER } }), result({ protocol_version: NONCE, environment: SIGNAL, [SIGNAL]: 1 })]) {
      lines.push(worldIdLogLine("enable", (await judgeWorldId(cfg, r, NONCE, SIGNAL)).why, (await judgeWorldId(cfg, r, NONCE, SIGNAL)).shape));
    }
    expect(lines).toHaveLength(8);
    for (const line of lines) {
      for (const s of SECRETS) expect(line.toLowerCase(), `${s} in ${line}`).not.toContain(s.toLowerCase());
      // no run of 16+ hex digits or digits at all: nothing number-like got through
      expect(line, line).not.toMatch(/[0-9a-fA-F]{16,}/);
      expect(line.length).toBeLessThan(4000);
    }
  });

  it("both flows write the line", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    portal(400, { success: false, code: "all_verifications_failed", detail: "All proof verifications failed." });
    expect(await checkWorldId(cfg, result(), NONCE, SIGNAL)).toBeNull();
    expect(log).toHaveBeenCalledTimes(1);
    expect(JSON.parse(log.mock.calls[0]![0] as string)).toMatchObject({ worldid: "enable", why: "portal_http", portal: { http: 400, code: "all_verifications_failed" } });
    // the sign-in: every way out of verifyWorldIdAnswer goes through the line, and the only console call in the file is the line
    const src = readFileSync(join(__dirname, "../src/worldid.ts"), "utf8");
    const answer = src.slice(src.indexOf("export async function verifyWorldIdAnswer"), src.indexOf("export function worldIdRoutes"));
    expect(answer.match(/\breturn (?!said\()[^;]*;/g)?.map((x) => x.trim())).toEqual(["return false;", 'return why === "ok";']); // not configured; said() itself
    for (const why of ["no_nonce", "nonce_taken", "not_on", "no_key", "nullifier_mismatch"]) expect(answer).toContain(`"${why}"`);
    expect([...src.matchAll(/console\.\w+\(([^\n]*)/g)].map((m) => m[1]!.slice(0, 15))).toEqual(["worldIdLogLine(", "worldIdLogLine("]);
  });
});
