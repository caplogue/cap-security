// #4693: which provided values a run's files read (test/wanted.ts) — decides which test servers start.
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, expect, test } from "vitest";
import { injectedBy } from "./wanted.ts";

// the call is spelled in two parts so that this file itself reads nothing when it is searched
const call = (arg: string) => "inj" + `ect(${arg})`;
const dir = mkdtempSync(join(tmpdir(), "cap-wanted-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const file = (name: string, text: string) => {
  const f = join(dir, name);
  mkdirSync(join(f, ".."), { recursive: true });
  writeFileSync(f, text);
  return f;
};

test("the names a file reads, and those of what it imports by a relative path", () => {
  file("helpers.ts", `import { inject } from "vitest";\nexport const base = ${call('"baseUrl"')};\nexport * from "./deep/more.js";`);
  file("deep/more.ts", `import { inject } from "vitest";\nexport const p = ${call("'persist'")};\nimport "../helpers.ts";`); // a cycle ends
  const a = file("a.test.ts", `import { base } from "./helpers";\nimport { inject } from "vitest";\nconst g = ${call(' "gateUrl" ')};`);
  const b = file("b.unit.test.ts", `import { thing } from "../src/thing.ts";\ntest("x", () => {});`);
  expect([...injectedBy([a])!].sort()).toEqual(["baseUrl", "gateUrl", "persist"]);
  expect([...injectedBy([b])!]).toEqual([]);
  expect([...injectedBy([a, b])!].sort()).toEqual(["baseUrl", "gateUrl", "persist"]);
});

test("an inject that is not vitest's is not counted", () => {
  file("other.ts", `export const v = container.${call("dep")};\nexport const w = ${call("dep")};`); // no import from "vitest"
  const e = file("e.test.ts", `import { inject, test } from "vitest";\nimport "./other.ts";\nconst s = injector.${call("x")};\nconst u = ${call('"mfaUrl"')};`);
  expect([...injectedBy([e])!]).toEqual(["mfaUrl"]);
});

test("comments are not read; a URL in a string is not a comment", () => {
  const g = file("g.test.ts", `import { inject } from "vitest";\n// ${call("anything at all")}\n/* ${call("x, y")}\n */\nconst u = "http://127.0.0.1/" + ${call('"relayUrl"')};`);
  expect([...injectedBy([g])!]).toEqual(["relayUrl"]);
});

test("a dynamic import is followed; a name that is not a plain string means every server", () => {
  file("lazy.ts", `import { inject } from "vitest";\nexport const u = ${call('"saleUrl"')};`);
  const c = file("c.test.ts", `const m = await import("./lazy.ts");`);
  expect([...injectedBy([c])!]).toEqual(["saleUrl"]);
  const d = file("d.test.ts", `import { inject } from "vitest";\nconst k = "baseUrl";\nconst u = ${call("k")};`);
  expect(injectedBy([d])).toBeNull();
  expect(injectedBy([c, d])).toBeNull();
});
