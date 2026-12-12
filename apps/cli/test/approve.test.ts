// `cap login` prints the approve link with the number to pick on the approve page (audit T-29).
import { describe, expect, it } from "vitest";
import { approveMessage } from "../src/approve.ts";

describe("approveMessage", () => {
  it("shows the approve link and the number to pick", () => {
    const m = approveMessage("https://vault.example.test/#approve=abc", 42);
    expect(m).toContain("https://vault.example.test/#approve=abc");
    expect(m).toContain("pick this number:  42");
    expect(m.indexOf("#approve=abc")).toBeLessThan(m.indexOf("42"));
  });

  it("an older server without a number: only the link", () => {
    const m = approveMessage("https://vault.example.test/#approve=abc", null);
    expect(m).toContain("#approve=abc");
    expect(m).not.toContain("pick this number");
  });
});
