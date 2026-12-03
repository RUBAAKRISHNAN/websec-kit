import { defineConfig } from "tsup";

// Builds both module formats so the package works with `import` and `require`.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  // tsup 8 sets the "baseUrl" option internally when it builds .d.ts files.
  // TypeScript 6 deprecates baseUrl, so we acknowledge the deprecation here
  // until tsup ships a release that no longer sets it.
  dts: { compilerOptions: { ignoreDeprecations: "6.0" } },
  sourcemap: true,
  clean: true,
  target: "node20",
});
