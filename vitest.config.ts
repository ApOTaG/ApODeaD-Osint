import { defineConfig } from "vitest/config";
import { resolve } from "node:path";
export default defineConfig({
  resolve: { alias: { "@": resolve(import.meta.dirname, "src") } },
  // Component tests opt into jsdom per file with the `// @vitest-environment jsdom` docblock.
  esbuild: { jsx: "automatic" },
  test: { include: ["src/**/*.test.{ts,tsx}", "tests/unit/**/*.test.ts"], environment: "node", testTimeout: 15000 },
});
