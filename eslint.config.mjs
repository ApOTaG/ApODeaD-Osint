import { FlatCompat } from "@eslint/eslintrc";
const compat = new FlatCompat({ baseDirectory: import.meta.dirname });
export default [
  { ignores: [".next/**", "node_modules/**", "coverage/**", "playwright-report/**", "test-results/**", "next-env.d.ts"] },
  ...compat.extends("next/core-web-vitals", "next/typescript"),
  {
    // Passive-only guarantee: provider code must never call fetch directly; it receives ctx.http (safeFetch).
    files: ["src/server/providers/**/*.ts"],
    ignores: ["**/*.test.ts"],
    rules: {
      "no-restricted-globals": ["error", { name: "fetch", message: "Use ctx.http (safeFetch). Direct fetch breaks the passive/SSRF guarantee." }],
      "no-restricted-imports": ["error", {
        paths: ["node:http", "node:https", "node:net", "node:child_process", "http", "https", "net", "child_process", "undici", "axios", "node-fetch"]
          .map((name) => ({ name, message: "Providers reach the network only through ctx.http (safeFetch). Passive local-binary wrappers must justify a disable directive." })),
      }],
      "no-eval": "error",
    },
  },
  { rules: { "no-eval": "error", "no-implied-eval": "error", "@typescript-eslint/no-explicit-any": "error" } },
];
