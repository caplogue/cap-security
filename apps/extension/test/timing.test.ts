// #3355: the extension keeps its last 20 unlocks' times in storage.local, as the web vault's one-line form.
import { describe, expect, it } from "vitest";
import { keepTiming, recentTimings, TIMING_KEY, unlockTiming } from "../src/timing.ts";

function memStore() {
  const m: Record<string, unknown> = {};
  return { m, get: async (k: string[]) => Object.fromEntries(k.filter((x) => x in m).map((x) => [x, m[x]])), set: async (o: Record<string, unknown>) => void Object.assign(m, o) };
}

describe("extension unlock times (#3355)", () => {
  it("one unlock makes one line with each step, without the person's time in the second step", () => {
    let t = 1000;
    const tm = unlockTiming("signin", () => t);
    tm.onStage("prelogin", 20, { rt: 1, place: "local-NRT" });
    tm.onStage("kdf", 400, { rt: 0 });
    tm.onStage("login", 50, { rt: 1 });
    tm.onStage("second_wait", 2000);
    tm.onStage("second", 30, { rt: 1 });
    tm.onStage("vaults", 30, { rt: 1, vaults: 2 });
    tm.onStage("sync", 60, { rt: 2, vaults: 2, items: 10 });
    t = 1000 + 2700;
    expect(tm.line()).toBe("unlock signin total=700 prelogin=20 kdf=400 login=50 second_wait=2000 second=30 vaults=30 sync=60 rt=6 nvaults=2 nitems=10 place=local-NRT");
  });
  it("keeps the last 20, newest first, and nothing that is not such a line", async () => {
    const s = memStore();
    for (let i = 0; i < 25; i++) await keepTiming(s, `unlock unlock total=${i} kdf=1 rt=1`);
    await keepTiming(s, "unlock unlock total=1 email=you@example.com");
    await keepTiming(s, "you@example.com");
    const got = await recentTimings(s);
    expect(got).toHaveLength(20);
    expect(got[0]).toBe("unlock unlock total=24 kdf=1 rt=1");
    expect(JSON.stringify(s.m[TIMING_KEY])).not.toContain("@");
  });
  it("drops a placement or step name that could carry anything else", () => {
    const tm = unlockTiming("unlock", () => 0);
    tm.onStage("login", 5, { rt: 1, place: "local-NRT you@example.com" });
    tm.onStage("you@example.com" as never, 5);
    expect(tm.line()).toBe("unlock unlock total=0 login=5 rt=1");
  });
});
