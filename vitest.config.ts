import { defineConfig } from "vitest/config";
import { resolve } from "node:path";
export default defineConfig({
  resolve: { alias: { "@": resolve(import.meta.dirname, "src") } },
  // Component tests opt into jsdom per file with the `// @vitest-environment jsdom` docblock.
  // Vite 8 transforms with oxc (the esbuild option is ignored): tsconfig has jsx "preserve", so tests need the automatic runtime.
  oxc: { jsx: { runtime: "automatic" } },
  test: { include: ["src/**/*.test.{ts,tsx}", "tests/unit/**/*.test.ts"], environment: "node", testTimeout: 15000 },
});
