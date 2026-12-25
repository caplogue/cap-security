// #3258: the app started as administrator starts again with the usual rights.
import { describe, expect, it } from "vitest";
import { deElevate, isElevated } from "../src/elevate.mjs";

const HIGH = "Mandatory Label\\High Mandatory Level   Label   S-1-16-12288";
const MEDIUM = "Mandatory Label\\Medium Mandatory Level Label   S-1-16-8192";

function run(over = {}) {
  const calls = [];
  const logs = [];
  let saved = [];
  const env = {
    groups: () => HIGH,
    past: () => saved,
    now: 1_000_000,
    save: (t) => (saved = t),
    release: () => calls.push("release"),
    reclaim: () => calls.push("reclaim"),
    launch: () => void calls.push("launch"),
    log: (...a) => logs.push(a.join(" ")),
    ...over,
  };
  return { env, calls, logs };
}

describe("elevation", () => {
  it("reads the integrity level", () => {
    expect(isElevated(HIGH)).toBe(true);
    expect(isElevated("x S-1-16-16384")).toBe(true);
    expect(isElevated(MEDIUM)).toBe(false);
    expect(isElevated("")).toBe(false);
  });
  it("does nothing with the usual rights", () => {
    const { env, calls } = run({ groups: () => MEDIUM });
    expect(deElevate(env)).toBe(false);
    expect(calls).toEqual([]);
  });
  it("lets go of the single-instance lock before the new copy starts", () => {
    const { env, calls } = run();
    expect(deElevate(env)).toBe(true);
    expect(calls).toEqual(["release", "launch"]);
  });
  it("stays when the new copy cannot be started", () => {
    const { env, calls } = run({ launch: () => ({ code: "ENOENT" }) });
    expect(deElevate(env)).toBe(false);
    expect(calls).toEqual(["release", "reclaim"]);
  });
  it("does not start itself for ever where the new copy is elevated again", () => {
    const { env, logs } = run();
    expect([deElevate(env), deElevate(env), deElevate(env)]).toEqual([true, true, false]);
    expect(logs.at(-1)).toBe("elevated stays (restart limit)");
  });
  it("stays when the count cannot be kept", () => {
    const { env, calls } = run({
      save: () => {
        throw Object.assign(new Error(), { code: "EACCES" });
      },
    });
    expect(deElevate(env)).toBe(false);
    expect(calls).toEqual([]);
  });
});
