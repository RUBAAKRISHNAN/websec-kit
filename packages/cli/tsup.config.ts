import { defineConfig } from "tsup";

// The CLI is an executable, not a library: ESM only, with a shebang so
// `npx websec` can run it directly.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm"],
  // No source maps: they would point at src/, which is not published,
  // and embed local paths.
  sourcemap: false,
  clean: true,
  target: "node22",
  banner: { js: "#!/usr/bin/env node" },
});
