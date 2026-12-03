// ESLint flat config. Type-aware rules from typescript-eslint catch unsafe
// patterns (like `any` leaking through) that matter in security code.
import js from "@eslint/js";
import tseslint from "typescript-eslint";
import prettier from "eslint-config-prettier";
import globals from "globals";

export default tseslint.config(
  {
    ignores: ["**/dist/**", "**/node_modules/**", "**/coverage/**"],
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      globals: { ...globals.node },
      parserOptions: {
        projectService: {
          allowDefaultProject: ["*.js", "packages/*/tsup.config.ts"],
        },
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      // The project rule: no `any`, anywhere.
      "@typescript-eslint/no-explicit-any": "error",
      // Security-relevant built-in rules.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    // Plain JS files (like this config) are not type-checked.
    files: ["**/*.js", "**/*.cjs", "**/*.mjs"],
    ...tseslint.configs.disableTypeChecked,
  },
  // Must stay last: turns off style rules that Prettier owns.
  prettier,
);
