import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// One test run for the whole monorepo: package unit tests, integration
// tests and (later) the attack simulations in tests/.
export default defineConfig({
  resolve: {
    // Test workspace packages against their source, not a stale build.
    alias: {
      "@websec-kit/core": fileURLToPath(new URL("./packages/core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    // argon2 hashing and 100-request loops need more than the 5s default.
    testTimeout: 30_000,
    include: ["packages/*/test/**/*.test.ts", "tests/**/*.test.ts"],
    environment: "node",
    coverage: {
      provider: "v8",
      include: ["packages/*/src/**/*.ts"],
      reporter: ["text", "html"],
      thresholds: {
        // Phase 1 target: the config layer must be thoroughly tested.
        "packages/core/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
        "packages/express/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
        "packages/frontend/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
      },
    },
  },
});
