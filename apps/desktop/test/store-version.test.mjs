import { describe, expect, it } from "vitest";
import { compare, goesBack, storeVersion } from "../scripts/store-version.mjs";

describe("the version of the Microsoft Store package", () => {
  it("never starts with 0", () => {
    expect(storeVersion("0.42.1")).toBe("1.42.1");
    expect(storeVersion("0.0.1")).toBe("1.0.1");
  });
  it("keeps going up as the app's version goes up, also past 1.0.0", () => {
    const apps = ["0.42.1", "0.42.2", "0.43.0", "0.100.0", "1.0.0", "1.0.1", "2.3.4", "10.0.0"];
    const stores = apps.map(storeVersion);
    for (let i = 1; i < stores.length; i++) expect(compare(stores[i], stores[i - 1])).toBeGreaterThan(0);
    expect(storeVersion("1.0.0")).toBe("2.0.0");
  });
  it("refuses a version that is not x.y.z or does not fit", () => {
    expect(() => storeVersion("0.42")).toThrow();
    expect(() => storeVersion("0.42.1-beta")).toThrow();
    expect(() => storeVersion("65535.0.0")).toThrow();
  });
  it("says when a build would go back", () => {
    expect(goesBack("1.42.1", "")).toBe("");
    expect(goesBack("1.42.1", "1.42.1.0")).toBe("");
    expect(goesBack("1.42.2", "1.42.1.0")).toBe("");
    expect(goesBack("1.41.9", "1.42.1.0")).not.toBe("");
    expect(goesBack("1.9.0", "1.10.0")).not.toBe("");
  });
});
