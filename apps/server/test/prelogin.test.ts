// Prelogin must not reveal whether an account exists (see src/prelogin.ts and docs/THREAT_MODEL.md).
import { describe, expect, inject, it } from "vitest";
import { DEFAULT_KDF, KDF_LADDER, type KdfParams, isKdfOnLadder, newId, newVaultKey, toB64url, wrap } from "@cap/core";
import { FAKE_RAISED_PER_256, fakeKdf, ladderIndex } from "../src/prelogin.ts";
import { spreadIps } from "./ip.ts";

spreadIps();

const baseUrl = inject("baseUrl");

const post = (path: string, body: unknown) =>
  fetch(baseUrl + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

const uniq = (tag: string) => `${tag}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.test`;

async function registerRaw(email: string, kdf: KdfParams): Promise<number> {
  const r = await post("/api/register", {
    account_id: newId(),
    email,
    salt: toB64url(crypto.getRandomValues(new Uint8Array(16))),
    kdf,
    ak: toB64url(crypto.getRandomValues(new Uint8Array(32))),
    wrapped_vk: await wrap(newVaultKey(), newVaultKey(), "test"),
  });
  return r.status;
}

async function prelogin(email: string): Promise<{ status: number; text: string; json: Record<string, unknown> }> {
  const r = await post("/api/prelogin", { email });
  const text = await r.text();
  return { status: r.status, text, json: JSON.parse(text) };
}

/** Recursive "shape": key names in order and the JS type of every leaf. */
function shape(v: unknown): unknown {
  if (v && typeof v === "object") return Object.entries(v).map(([k, x]) => [k, shape(x)]);
  return typeof v;
}

describe("prelogin enumeration resistance", () => {
  const RAISED: KdfParams = { m: 131072, t: 4, p: 4 };

  it("registered (default and raised KDF) and unknown emails get answers of identical shape", async () => {
    const def = uniq("def");
    const raised = uniq("raised");
    expect(await registerRaw(def, DEFAULT_KDF)).toBe(201);
    expect(await registerRaw(raised, RAISED)).toBe(201);

    const answers = await Promise.all([def, raised, uniq("unknown1"), uniq("unknown2"), uniq("unknown3")].map(prelogin));
    const reference = shape(answers[0]!.json);
    expect(reference).toEqual([
      ["salt", "string"],
      ["kdf", [["m", "number"], ["t", "number"], ["p", "number"]]],
      ["device_key", "boolean"],
    ]);
    for (const a of answers) {
      expect(a.status).toBe(200);
      expect(shape(a.json)).toEqual(reference);
      expect(a.json.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
      expect(isKdfOnLadder(a.json.kdf as KdfParams)).toBe(true);
      for (const n of Object.values(a.json.kdf as object)) expect(Number.isInteger(n)).toBe(true);
    }
    expect(answers[0]!.json.kdf).toEqual(DEFAULT_KDF);
    expect(answers[1]!.json.kdf).toEqual(RAISED);
  });

  it("the unknown-email answer is stable across calls and normalisation", async () => {
    const e = uniq("stable");
    const first = await prelogin(e);
    for (const variant of [e, e.toUpperCase(), `  ${e} `]) {
      const again = await prelogin(variant);
      expect(again.text).toBe(first.text); // byte-identical
    }
  });

  it("unknown emails sometimes get raised parameters, so a raised answer proves nothing", async () => {
    const answers = await Promise.all(Array.from({ length: 60 }, (_, i) => prelogin(uniq(`probe${i}`))));
    const raised = answers.filter((a) => JSON.stringify(a.json.kdf) !== JSON.stringify(DEFAULT_KDF));
    // P(no raised answer in 60) = (218/256)^60 ≈ 6e-5
    expect(raised.length).toBeGreaterThan(0);
    for (const a of raised) expect(isKdfOnLadder(a.json.kdf as KdfParams)).toBe(true);
  });

  it("rejects KDF parameters that are not on the ladder", async () => {
    expect(await registerRaw(uniq("off"), { m: 100000, t: 3, p: 4 })).toBe(400);
    expect(await registerRaw(uniq("off"), { m: 65536, t: 7, p: 4 })).toBe(400);
  });
});

describe("fake KDF generator (unit)", () => {
  it("ladderIndex reaches every rung and stays in range", () => {
    for (const n of [KDF_LADDER.m.length, KDF_LADDER.t.length, KDF_LADDER.p.length]) {
      const seen = new Set<number>();
      for (let b = 0; b < 256; b++) {
        const i = ladderIndex(b, n);
        expect(i).toBeGreaterThanOrEqual(0);
        expect(i).toBeLessThan(n);
        seen.add(i);
      }
      // A byte has 8 bits, so at most 9 rungs are reachable; all ladders are ≤ 9 long.
      expect(seen.size).toBe(n);
    }
  });

  it("every fake output is on the ladder and every ladder value is reachable", () => {
    const seen = { m: new Set<number>(), t: new Set<number>(), p: new Set<number>() };
    for (let r0 = 0; r0 < 256; r0++) {
      for (let b = 0; b < 256; b++) {
        const k = fakeKdf(Uint8Array.of(r0, b, b, b));
        expect(isKdfOnLadder(k)).toBe(true);
        seen.m.add(k.m);
        seen.t.add(k.t);
        seen.p.add(k.p);
      }
    }
    expect([...seen.m].sort((a, b) => a - b)).toEqual([...KDF_LADDER.m]);
    expect([...seen.t].sort((a, b) => a - b)).toEqual([...KDF_LADDER.t]);
    expect([...seen.p].sort((a, b) => a - b)).toEqual([...KDF_LADDER.p]);
    // Exactly FAKE_RAISED_PER_256 of the 256 values of the first byte select raised parameters.
    const raised = Array.from({ length: 256 }, (_, r0) => fakeKdf(Uint8Array.of(r0, 0xff, 0xff, 0xff)))
      .filter((k) => JSON.stringify(k) !== JSON.stringify(DEFAULT_KDF)).length;
    expect(raised).toBe(FAKE_RAISED_PER_256);
  });
});
