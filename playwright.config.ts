import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "tests/e2e",
  timeout: 60_000,
  use: { baseURL: "http://localhost:3000", trace: "retain-on-failure" },
  webServer: { command: "npm run build && npm run start", url: "http://localhost:3000", env: { DEMO_MODE: "1" }, reuseExistingServer: true, timeout: 240_000 },
});
