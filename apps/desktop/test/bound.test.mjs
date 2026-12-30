// 監査 T-59 in the desktop app: the window runs the web vault's own code (scripts/copy-web.mjs copies
// apps/web/dist), so its requests are signed the same way. The session key is a CryptoKey that cannot be
// read out, kept by the page in the app's own IndexedDB (apps/web/src/ui/quick.ts, packages/core/src/quicklock.ts) — no file to wrap
// with safeStorage. These checks keep that true.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const web = (p) => readFileSync(join(root, "apps", "web", p), "utf8");

describe("desktop: sessions bound to the device (監査 T-59)", () => {
  it("the web vault the app ships turns binding on and keeps the key in IndexedDB", () => {
    expect(web("src/ui/state.ts")).toMatch(/client\.bindSessions\s*=/);
    // #5169: the session and its key are kept by QuickLock in IndexedDB (the record's `proof`)
    expect(web("src/ui/quick.ts")).toMatch(/new QuickLock\(store, client, slot\)/);
    expect(readFileSync(join(root, "packages", "core", "src", "quicklock.ts"), "utf8")).toMatch(/const proof = this\.client\.sessionKey;/);
    expect(readFileSync(join(root, "apps", "desktop", "scripts", "copy-web.mjs"), "utf8")).toMatch(/apps\/web\/dist/);
  });

  it.skipIf(!existsSync(join(root, "apps", "web", "dist", "app.js")))("the built vault code signs requests (x-cap-proof)", () => {
    expect(web("dist/app.js")).toContain("x-cap-proof");
  });
});
