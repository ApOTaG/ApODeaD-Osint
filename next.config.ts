import type { NextConfig } from "next";

// Security headers / CSP live in src/middleware.ts (part W10).
const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  serverExternalPackages: ["better-sqlite3", "bullmq", "ioredis"],
};
export default config;
