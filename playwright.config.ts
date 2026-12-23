import { defineConfig } from "@playwright/test";

// E2E runs against the production build (`next build` + `next start`) in demo mode: no network, deterministic data.
const PORT = Number(process.env.E2E_PORT ?? 3100);
const BASE_URL = `http://localhost:${PORT}`;

export default defineConfig({
  testDir: "tests/e2e",
  timeout: process.env.CI ? 180_000 : 90_000, // shared CI runners render WebGL in software
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: BASE_URL,
    trace: "retain-on-failure",
    viewport: { width: 1440, height: 900 },
    // Software WebGL so Sigma works in headless runners without a GPU.
    launchOptions: {
      args: ["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist"],
    },
  },
  webServer: {
    command: "npm run build && npm run start",
    url: `${BASE_URL}/api/health`,
    env: {
      DEMO_MODE: "1",
      PORT: String(PORT),
      DATABASE_PATH: process.env.E2E_DATABASE_PATH ?? "./data/e2e.db",
      RATE_LIMIT_PER_MIN: "1000",
      NEXT_TELEMETRY_DISABLED: "1",
    },
    reuseExistingServer: !process.env.CI,
    timeout: 420_000,
  },
});
