// audit.log as a hash chain (audit T-31).
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GENESIS, append, verify } from "../src/auditlog.ts";

let dir: string;
const file = () => join(dir, "audit.log");
const lines = () => readFileSync(file(), "utf8").split("\n").filter(Boolean);
const put = (ls: string[]) => writeFileSync(file(), ls.map((l) => l + "\n").join(""));
const three = () => {
  append(dir, { time: "2026-12-11T00:00:01.000Z", kind: "reveal", item: "a1", field: "password" });
  append(dir, { time: "2026-12-11T00:00:02.000Z", kind: "fill", item: "b2", field: "totp" });
  append(dir, { time: "2026-12-11T00:00:03.000Z", kind: "reveal_denied", item: "c3", field: "notes" });
};

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "cap-audit-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("audit log chain", () => {
  it("3 lines verify; the first prev is 64 zeros and each prev is the hash before", () => {
    three();
    expect(verify(dir)).toEqual({ ok: true, chained: 3, legacy: 0 });
    const ls = lines();
    expect(ls[0]).toContain(`\tprev=${GENESIS}\t`);
    expect(ls[1]).toContain(`\tprev=${ls[0]!.slice(-64)}\t`);
  });

  it("changing the 2nd line fails", () => {
    three();
    const ls = lines();
    ls[1] = ls[1]!.replace("item=b2", "item=zz");
    put(ls);
    expect(verify(dir)).toMatchObject({ ok: false, line: 2 });
  });

  it("removing the 2nd line fails", () => {
    three();
    const ls = lines();
    ls.splice(1, 1);
    put(ls);
    expect(verify(dir)).toMatchObject({ ok: false, line: 2 });
  });

  it("swapping lines fails", () => {
    three();
    const ls = lines();
    put([ls[0]!, ls[2]!, ls[1]!]);
    expect(verify(dir).ok).toBe(false);
  });

  it("old unchained lines before the chain count as legacy; one inserted after it fails", () => {
    put(["2026-12-01T00:00:00.000Z\treveal\titem=old\tfield=password", "2026-12-02T00:00:00.000Z\tfill\titem=old\tfield=password"]);
    three();
    expect(verify(dir)).toEqual({ ok: true, chained: 3, legacy: 2 });
    const ls = lines();
    put([...ls.slice(0, 3), "2026-12-11T00:00:02.500Z\treveal\titem=x\tfield=password", ...ls.slice(3)]);
    expect(verify(dir)).toMatchObject({ ok: false, line: 4 });
  });

  it("an empty or missing log verifies; tabs and newlines in a field are refused", () => {
    expect(verify(dir)).toEqual({ ok: true, chained: 0, legacy: 0 });
    expect(() => append(dir, { time: "t", kind: "reveal", item: "a\tb", field: "password" })).toThrow();
    expect(() => append(dir, { time: "t", kind: "reveal", item: "a", field: "pass\nword" })).toThrow();
  });
});
