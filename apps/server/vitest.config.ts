import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globalSetup: ["./test/setup.ts"],
    setupFiles: ["./test/fresh-sockets.ts"],
    testTimeout: 180_000,
    hookTimeout: 180_000,
    fileParallelism: false,
    // @cloudflare/containers imports cloudflare:workers (the Workers runtime): load it through vite so the
    // alias below gives Node a stub (the tests that run the Worker in-process, #2190)
    server: { deps: { inline: ["@cloudflare/containers"] } },
  },
  resolve: { alias: { "cloudflare:workers": fileURLToPath(new URL("./test/cloudflare-workers-stub.ts", import.meta.url)) } },
});
