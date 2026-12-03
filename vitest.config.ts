import { defineConfig } from "vitest/config";

// One test run for the whole monorepo: package unit tests, integration
// tests and (later) the attack simulations in tests/.
export default defineConfig({
  test: {
    include: ["packages/*/test/**/*.test.ts", "tests/**/*.test.ts"],
    environment: "node",
  },
});
