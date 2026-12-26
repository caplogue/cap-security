// #3640: the post-quantum steps of a shared vault (src/routes/pqprogress.ts), and the screen's wording
// (plan-cloud-w25-w33.md §2: never "safe from quantum computers"; the shared keys use both methods).
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { pqStage, tally } from "../src/routes/pqprogress.ts";

describe("pqStage", () => {
  it("each step needs the one before it", () => {
    expect(pqStage({ v1_off: 0, no_v2_key: 1, v1_seals: 2 })).toBe("waiting");
    expect(pqStage({ v1_off: 0, no_v2_key: 1, v1_seals: 0 })).toBe("waiting");
    expect(pqStage({ v1_off: 0, no_v2_key: 0, v1_seals: 1 })).toBe("keys");
    expect(pqStage({ v1_off: 0, no_v2_key: 0, v1_seals: 0 })).toBe("rotated");
    expect(pqStage({ v1_off: 1, no_v2_key: 0, v1_seals: 0 })).toBe("v1_off");
  });
  it("tally has every stage", () => {
    expect(tally([])).toEqual({ waiting: 0, keys: 0, rotated: 0, v1_off: 0 });
    expect(tally([{ v1_off: 1, no_v2_key: 0, v1_seals: 0 }, { v1_off: 0, no_v2_key: 0, v1_seals: 3 }])).toEqual({ waiting: 0, keys: 1, rotated: 0, v1_off: 1 });
  });
});

describe("the screen never claims safety from quantum computers", () => {
  const web = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "web", "src");
  const files = [
    ...readdirSync(join(web, "ui")).filter((f) => f.endsWith(".ts")).map((f) => join(web, "ui", f)),
    ...readdirSync(join(web, "i18n", "locales")).map((f) => join(web, "i18n", "locales", f)),
  ];
  const BAD = [/量子コンピューターでも安全/, /量子(コンピューター|計算機)(から|に対して)も(安全|守られ)/, /safe (even )?from (a )?(future )?quantum/i, /quantum[- ](safe|proof)/i];
  it("no file says it", () => {
    const hits = files.flatMap((f) => {
      const s = readFileSync(f, "utf8");
      return BAD.filter((re) => re.test(s)).map((re) => `${f.split(/[\\/]/).slice(-2).join("/")}: ${re}`);
    });
    expect(hits).toEqual([]);
  });
});
