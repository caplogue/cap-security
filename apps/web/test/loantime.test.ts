// #3113: the time left shown on a loan (apps/web/src/ui/loantime.ts).
import { describe, expect, it } from "vitest";
import { timeLeft } from "../src/ui/loantime.ts";

describe("timeLeft", () => {
  const now = 1_800_000_000_000;
  it("is empty when there is no end or the end has passed", () => {
    expect(timeLeft(null, now)).toBe("");
    expect(timeLeft(now, now)).toBe("");
    expect(timeLeft(now - 1, now)).toBe("");
  });
  it("counts seconds under a minute, rounding up", () => {
    expect(timeLeft(now + 1, now)).toBe("1 s left");
    expect(timeLeft(now + 59_000, now)).toBe("59 s left");
  });
  it("counts minutes up to two hours, then hours and minutes", () => {
    expect(timeLeft(now + 60_000, now)).toBe("1 min left");
    expect(timeLeft(now + 61_000, now)).toBe("2 min left");
    expect(timeLeft(now + 119 * 60_000, now)).toBe("119 min left");
    expect(timeLeft(now + 125 * 60_000, now)).toBe("2 h 5 min left");
  });
});
