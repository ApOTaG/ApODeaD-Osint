import type { NextConfig } from "next";

// Security headers / CSP live in src/middleware.ts (part W10).
const config: NextConfig = {
  // @fix Q1-15 | author: fixer-01
  // The standalone server bundle is only for the Docker image (which sets NEXT_OUTPUT=standalone). A plain
  // `npm run build && npm run start` uses `next start`, which warns when output is "standalone".
  ...(process.env.NEXT_OUTPUT === "standalone" ? { output: "standalone" as const } : {}),
  poweredByHeader: false,
  // @fix U-11 | author: fixer-01 The dev-tools badge (a grey 40px "N" button at the bottom left, only in `next dev`) is not part of
  // the app; production builds never contain it.
  devIndicators: false,
  reactStrictMode: true,
  serverExternalPackages: ["better-sqlite3", "bullmq", "ioredis"],
  // @fix Q1-14 | author: fixer-01
  // The middleware matcher skips /_next/static (immutable, cacheable chunks), so these headers are set here. They do
  // not touch the CSP nonce setup, which only concerns documents.
  async headers() {
    return [
      {
        source: "/_next/static/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
          { key: "X-Robots-Tag", value: "noindex, nofollow" },
        ],
      },
    ];
  },
};
export default config;
