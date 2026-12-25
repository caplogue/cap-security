import { describe, expect, it } from "vitest";
import { RELAUNCH_MAX, RELAUNCH_WINDOW_MS, relaunchPlan } from "../src/relaunch.mjs";

describe("relaunchPlan (#3220)", () => {
  it("stops after the limit and allows again once the window has passed", () => {
    let times = [];
    for (let i = 0; i < RELAUNCH_MAX; i++) {
      const p = relaunchPlan(times, 1000 + i);
      expect(p.allowed).toBe(true);
      times = p.times;
    }
    expect(relaunchPlan(times, 2000).allowed).toBe(false);
    expect(relaunchPlan(times, 1000 + RELAUNCH_MAX + RELAUNCH_WINDOW_MS).allowed).toBe(true);
  });
  it("ignores a broken file", () => {
    expect(relaunchPlan("x", 5)).toEqual({ allowed: true, times: [5] });
    expect(relaunchPlan([null, "a", 99], 5).times).toEqual([5]);
  });
});
