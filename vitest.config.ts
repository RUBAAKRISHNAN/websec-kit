import { defineConfig } from "vitest/config";

// One test run for the whole monorepo: package unit tests, integration
// tests and (later) the attack simulations in tests/.
export default defineConfig({
  test: {
    include: ["packages/*/test/**/*.test.ts", "tests/**/*.test.ts"],
    environment: "node",
    coverage: {
      provider: "v8",
      include: ["packages/*/src/**/*.ts"],
      reporter: ["text", "html"],
      thresholds: {
        // Phase 1 target: the config layer must be thoroughly tested.
        "packages/core/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
      },
    },
  },
});
