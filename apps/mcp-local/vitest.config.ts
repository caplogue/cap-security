import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Reuse the server's integration setup: wrangler dev + a temporary local D1.
    globalSetup: ["./test/setup.ts"],
    testTimeout: 180_000,
    hookTimeout: 180_000,
    fileParallelism: false,
  },
});
