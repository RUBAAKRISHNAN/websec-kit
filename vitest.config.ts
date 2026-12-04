import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// One config for the whole monorepo. `npm test` runs the package tests
// (packages/); `npm run test:attacks` runs tests/ (attack simulations
// against the demo apps, plus their safety and packaging checks). They are
// separate because the attack suite would push `npm run check` well past a
// minute and make the two compete for CPU.
export default defineConfig({
  resolve: {
    // Test workspace packages against their source, not a stale build.
    alias: {
      "@websec-kit/core": fileURLToPath(new URL("./packages/core/src/index.ts", import.meta.url)),
      "websec-kit": fileURLToPath(new URL("./packages/express/src/index.ts", import.meta.url)),
      "@websec-kit/frontend": fileURLToPath(
        new URL("./packages/frontend/src/index.ts", import.meta.url),
      ),
    },
  },
  test: {
    // argon2 hashing and 100-request loops need more than the 5s default.
    testTimeout: 30_000,
    // The attack tests start the demo apps (argon2-hashed seed users) in hooks.
    hookTimeout: 30_000,
    include: ["packages/*/test/**/*.test.ts", "tests/**/*.test.ts"],
    environment: "node",
    coverage: {
      provider: "v8",
      include: ["packages/*/src/**/*.ts"],
      // The CLI's executable entry only wires real stdin/stdout into runCli();
      // it is exercised by packages/cli/test/built.test.ts in a child process.
      exclude: ["packages/cli/src/index.ts"],
      reporter: ["text", "html", "json-summary"],
      thresholds: {
        // Phase 1 target: the config layer must be thoroughly tested.
        "packages/core/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
        "packages/express/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
        "packages/frontend/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
        "packages/cli/src/**": { lines: 90, functions: 90, branches: 90, statements: 90 },
      },
    },
  },
});
