// #3355: CAP_TIMING=1 puts one line on stderr with the time of each step (the real `cap read` is in apps/server/test/machine.test.ts).
import { describe, expect, it } from "vitest";
import { CapClient } from "@cap/core";
import { newTiming, timingAsked, watchTiming } from "../src/timing.ts";

describe("CAP_TIMING (#3355)", () => {
  it("adds up the steps into one line, without the person's time in the second step", () => {
    const t = newTiming();
    t.onStage("prelogin", 20.4, { rt: 1, place: "local-NRT" });
    t.onStage("kdf", 400, { rt: 0, kdf_m: 65536 });
    t.onStage("login", 50, { rt: 1 });
    t.onStage("second_wait", 3000);
    t.onStage("vaults", 30, { rt: 1, vaults: 3 });
    t.onStage("sync", 60, { rt: 3, vaults: 3, items: 100 });
    t.onStage("sync", 10, { rt: 3, vaults: 3, items: 100 });
    expect(t.line("read", 4000)).toBe("cap timing read total=1000 prelogin=20 kdf=400 login=50 second_wait=3000 vaults=30 sync=70 rt=9 nvaults=3 nitems=100 place=local-NRT");
  });
  it("takes nothing but step names, numbers and a placement", () => {
    const t = newTiming();
    t.onStage("login" as never, 5, { rt: 1, place: "local-NRT you@example.com" } as never);
    t.onStage("a@b.example" as never, 5);
    t.onStage("sync", 5, { email: "you@example.com", id: "0f3a9c2e" } as never);
    const line = t.line("https://x", 10);
    expect(line).toBe("cap timing other total=10 login=5 sync=5 rt=1");
    expect(line).not.toMatch(/@|https|0f3a/);
  });
  it("is off unless CAP_TIMING=1", () => {
    expect(timingAsked({})).toBe(false);
    expect(timingAsked({ CAP_TIMING: "0" })).toBe(false);
    expect(timingAsked({ CAP_TIMING: "1" })).toBe(true);
    const c = new CapClient("https://vault.example.com");
    watchTiming(c, "read", {});
    expect(c.onStage).toBeNull();
  });
});
