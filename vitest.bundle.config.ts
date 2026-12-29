import { defineConfig } from "vitest/config";

const config: ReturnType<typeof defineConfig> = defineConfig({
  test: {
    name: "bundle",
    environment: "node",
    globals: false,
    // Some of these tests read the imports of every source file or start other
    // Node processes. On a busy machine they need longer than the 5s default
    // although nothing is wrong. The same limit as in vitest.config.ts still
    // fails a test that hangs.
    testTimeout: 30_000,
    include: [
      "tests/build/**/*.test.js"
    ]
  }
});

export default config;
